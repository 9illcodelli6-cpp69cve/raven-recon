"""Tests for raven.reqlab.hash_tool: the offline hashing / evidence-digest workbench.

Every value here is the test's OWN made-up input, as a researcher's captured
evidence would be; the module only fingerprints it. The module computes plain
one-way digests only: it signs nothing, computes no HMAC and takes no key.
"""
import hashlib
import re

import pytest

from raven.reqlab import hash_tool as ht
from raven.reqlab.hash_tool import (
    ALGOS,
    DEFAULT_ALGOS,
    MAX_DATA_BYTES,
    NOTE_KINDS,
    WEAK_ALGOS,
    WEAK_NOTE,
    algorithms,
    compare,
    digest,
)

HEX_RE = re.compile(r"\A[0-9a-f]+\Z")

# A credential-shaped value, built from pieces so no literal looks real; we assert
# it never reaches the output (only its one-way digest ever could).
SECRET = "sk_" + "live_" + "Z9y8" * 8


def note_kinds(result) -> set:
    notes = result["notes"] if isinstance(result, dict) else result
    return {note.split(":", 1)[0] for note in notes}


# --------------------------------------------------------------------------- shape / contract

def test_no_signing_no_hmac_no_keys_in_source():
    import inspect

    src = inspect.getsource(ht)
    assert "import hmac" not in src and "hmac." not in src
    # No keyed/authenticated digest machinery and no key parameter anywhere.
    assert ".hmac" not in src
    for word in ("def digest(", "def compare("):
        assert "key" not in src[src.index(word):src.index(word) + 400].lower()


def test_module_docstring_states_golden_rule_and_hashing_only():
    doc = (ht.__doc__ or "").lower()
    assert "signals are review priorities, never verdicts" in doc
    assert "hmac" in doc and "no key" in doc
    assert "sign" in doc


def test_public_names_match_all():
    public = [n for n in dir(ht) if not n.startswith("_")]
    for name in ("digest", "compare", "algorithms", "ALGOS", "WEAK_ALGOS",
                 "DEFAULT_ALGOS", "MAX_DATA_BYTES", "NOTE_KINDS", "WEAK_NOTE"):
        assert name in public
    assert set(ht.__all__) <= set(public)


def test_algorithms_allow_list_exact():
    assert ALGOS == ("md5", "sha1", "sha256", "sha512", "blake2b")
    assert set(WEAK_ALGOS) == {"md5", "sha1"}
    assert DEFAULT_ALGOS == ALGOS
    triples = algorithms()
    assert [name for name, _weak, _label in triples] == list(ALGOS)
    for name, weak, label in triples:
        assert weak is (name in WEAK_ALGOS)
        assert label


# --------------------------------------------------------------------------- digest: happy path

def test_digest_all_algos_and_values_match_hashlib():
    data = b"captured-response-body"
    result = digest(data)
    assert set(result["digests"]) == set(ALGOS)
    assert result["length"] == len(data)
    for name, hexd in result["digests"].items():
        assert HEX_RE.fullmatch(hexd)
        assert hexd == hashlib.new(name, data).hexdigest()


def test_digest_dict_order_is_canonical():
    result = digest("x", algos=["sha512", "md5", "blake2b", "sha1", "sha256"])
    assert list(result["digests"]) == list(ALGOS)


def test_digest_str_and_bytes_agree():
    text = "héllo-wörld"
    assert digest(text)["digests"] == digest(text.encode("utf-8"))["digests"]


def test_digest_empty_input():
    result = digest(b"")
    assert result["length"] == 0
    assert result["digests"]["sha256"] == hashlib.sha256(b"").hexdigest()


def test_digest_none_is_empty():
    assert digest(None)["digests"]["sha256"] == hashlib.sha256(b"").hexdigest()


@pytest.mark.parametrize("alias,canonical", [
    ("SHA-256", "sha256"), ("Sha_512", "sha512"), (" MD5 ", "md5"),
    ("BLAKE2B", "blake2b"), ("sha-1", "sha1"),
])
def test_digest_algo_name_normalisation(alias, canonical):
    result = digest("data", algos=alias)
    assert list(result["digests"]) == [canonical]


# --------------------------------------------------------------------------- digest: weak labelling

def test_weak_algos_are_labelled_legacy_not_security():
    result = digest("data", algos=["md5", "sha1", "sha256"])
    assert result["weak"] == ["md5", "sha1"]
    for name in ("md5", "sha1"):
        assert result["labels"][name] == WEAK_NOTE
        assert "not security" in result["labels"][name]
    assert result["labels"]["sha256"] != WEAK_NOTE
    assert "weak-digest" in note_kinds(result)


def test_strong_only_has_no_weak_note():
    result = digest("data", algos=["sha256", "sha512", "blake2b"])
    assert result["weak"] == []
    assert "weak-digest" not in note_kinds(result)


# --------------------------------------------------------------------------- digest: defensive

def test_digest_unknown_algo_noted_and_skipped():
    result = digest("data", algos=["sha256", "crc32", "whirlpool"])
    assert list(result["digests"]) == ["sha256"]
    assert "unknown-algo" in note_kinds(result)


def test_digest_all_unknown_algos_notes_no_algorithm():
    result = digest("data", algos=["nope", "md6"])
    assert result["digests"] == {}
    kinds = note_kinds(result)
    assert "no-algorithm" in kinds and "unknown-algo" in kinds


def test_digest_junk_algos_type_falls_back_to_default():
    result = digest("data", algos=12345)
    # A bare unusable value is treated as one unknown name, not a crash.
    assert isinstance(result["digests"], dict)
    assert "notes" in result


def test_digest_non_text_value_is_coerced_not_raised():
    result = digest(["a", "list", 1])
    assert result["digests"]  # something was hashed
    assert "input-coerced" in note_kinds(result)


def test_every_note_prefix_is_a_known_kind():
    for result in (
        digest(["x"], algos=["md5", "bogus"]),
        digest(None),
        compare(["a"], "b"),
    ):
        assert note_kinds(result) <= set(NOTE_KINDS)


# --------------------------------------------------------------------------- digest: input cap

def test_digest_truncates_oversize_input_and_notes_it():
    raw = b"A" * (MAX_DATA_BYTES + 500)
    result = digest(raw)
    assert result["length"] == MAX_DATA_BYTES
    assert "input-truncated" in note_kinds(result)
    assert result["digests"]["sha256"] == hashlib.sha256(b"A" * MAX_DATA_BYTES).hexdigest()


def test_digest_at_cap_is_not_truncated():
    raw = b"B" * MAX_DATA_BYTES
    result = digest(raw)
    assert result["length"] == MAX_DATA_BYTES
    assert "input-truncated" not in note_kinds(result)


# --------------------------------------------------------------------------- determinism

def test_digest_is_deterministic():
    assert digest("same-bytes") == digest("same-bytes")


def test_digest_order_independent_of_requested_order():
    a = digest("d", algos=["md5", "sha256"])
    b = digest("d", algos=["sha256", "md5"])
    assert a["digests"] == b["digests"]
    assert a["weak"] == b["weak"]


# --------------------------------------------------------------------------- compare

def test_compare_identical_values_match():
    result = compare(b"same body", b"same body")
    assert result["match"] is True
    assert result["sha256_a"] == result["sha256_b"] == hashlib.sha256(b"same body").hexdigest()
    assert "equal" in result["note"]


def test_compare_different_values_do_not_match():
    result = compare("body one", "body two")
    assert result["match"] is False
    assert result["sha256_a"] != result["sha256_b"]
    assert "differ" in result["note"]


def test_compare_same_length_difference_noted():
    result = compare("aaaa", "bbbb")
    assert result["match"] is False
    assert "same length" in result["note"]


def test_compare_length_fields():
    result = compare("abc", "abcdef")
    assert result["length_a"] == 3 and result["length_b"] == 6


def test_compare_str_bytes_equivalent():
    assert compare("héllo", "héllo".encode("utf-8"))["match"] is True


def test_compare_is_order_independent_for_match():
    assert compare("x", "y")["match"] == compare("y", "x")["match"]
    assert compare("x", "x")["match"] is True


def test_compare_truncates_and_notes():
    big = "C" * (MAX_DATA_BYTES + 10)
    result = compare(big, big)
    assert result["match"] is True
    assert "input-truncated" in note_kinds(result)


# --------------------------------------------------------------------------- redaction / no leakage

def test_secret_value_never_appears_in_digest_output():
    result = digest(SECRET)
    blob = repr(result)
    assert SECRET not in blob
    # Only one-way digests of it are present.
    assert result["digests"]["sha256"] == hashlib.sha256(SECRET.encode()).hexdigest()


def test_secret_value_never_appears_in_compare_output():
    result = compare(SECRET, SECRET + "x")
    blob = repr(result)
    assert SECRET not in blob


# --------------------------------------------------------------------------- neutral wording

def test_no_verdict_language_in_any_output_text():
    texts = []
    for result in (digest("data", algos=["md5", "sha256"]), digest(["x"]),
                   compare("a", "b"), compare("a", "a")):
        texts.extend(result.get("notes", ()))
        if "note" in result:
            texts.append(result["note"])
        texts.extend(result.get("labels", {}).values())
    joined = " ".join(texts).lower()
    assert "vulnerable" not in joined
    assert "exploitable" not in joined
    for _name, _weak, label in algorithms():
        assert "vulnerable" not in label.lower() and "exploitable" not in label.lower()
