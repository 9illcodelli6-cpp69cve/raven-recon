"""Tests for raven.reqlab.textdiff (text, header and response comparison)."""

from __future__ import annotations

import json
import re
import time

import pytest

from raven.analyzers import json_diff as jd
from raven.reqlab import textdiff as td

# Fake credentials are assembled from pieces so no credential-shaped literal
# exists in this file.
API_KEY = "sk_" + "live_" + "a1B2c3D4" * 3
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
JWT_A = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcDEF123456ghiJKL"
JWT_B = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiI5OTk5OTk5OTk5In0" + "." + "zzzDEF123456ghiJKL"
PASSWORD = "hunter2-" + "Correct-Horse"
SESSION_A = "s3ss10n" + "AAAA1111bbbb"
SESSION_B = "s3ss10n" + "ZZZZ9999yyyy"
UUID_A = "550e8400-e29b-41d4-a716-446655440000"
UUID_B = "0f8fad5b-d9cb-469f-a165-70867728950e"

HTML_A = (
    "<!DOCTYPE html><html><head><title>Account - Alice</title>\n"
    '<meta name="csrf-token" content="AAAAbbbb1111cccc2222">\n'
    '<script nonce="n0nceAAA111">var t = "x";</script></head>\n'
    '<body><div class="main"><h1>Welcome Alice</h1>\n'
    "<p>Your balance is 100 EUR</p>\n"
    '<form><input type="hidden" name="authenticity_token" value="tok111aaa222bbb"></form>\n'
    '<a href="/static/app.js?v=1700000001">app</a>\n'
    "<span>Generated 2026-12-11T10:00:00Z req " + UUID_A + "</span>\n"
    "</div></body></html>"
)
# Same page captured a few seconds later: only per-request values differ.
HTML_A2 = (
    HTML_A.replace("AAAAbbbb1111cccc2222", "ZZZZyyyy9999xxxx8888")
    .replace("n0nceAAA111", "n0nceBBB222")
    .replace("tok111aaa222bbb", "tok999zzz888yyy")
    .replace("1700000001", "1700000999")
    .replace("10:00:00Z", "10:00:07Z")
    .replace(UUID_A, UUID_B)
)
HTML_HEADERS = {"Content-Type": "text/html; charset=utf-8"}


def _resp(body, status=200, headers=None):
    return {"status": status, "headers": HTML_HEADERS if headers is None else headers, "body": body}


def _all_output(diff):
    """Everything a caller can show a user for one diff."""
    return "\n".join((
        json.dumps(diff.to_dict(), ensure_ascii=False),
        td.render_unified(diff),
        td.render_side_by_side(diff),
        td.render_html(diff),
    ))


def _apply(diff):
    """Rebuild side b from side a and the opcodes."""
    out = []
    for op in diff.ops:
        if op.tag == "equal":
            out.extend(diff.a_units[op.a_start:op.a_end])
        elif op.tag in ("insert", "replace"):
            out.extend(diff.b_units[op.b_start:op.b_end])
    return out


# ---------------------------------------------------------------------------
# diff_text: basics
# ---------------------------------------------------------------------------

def test_identical_texts_have_no_changes():
    d = td.diff_text("a\nb\nc\n", "a\nb\nc\n")
    assert d.identical is True
    assert d.has_changes is False
    assert d.similarity == 1.0
    assert [op.tag for op in d.ops] == ["equal"]
    assert td.render_unified(d) == ""
    assert td.render_side_by_side(d).startswith("(no differences)")


def test_line_diff_opcodes_and_line_numbers():
    d = td.diff_text("a\nb\nc\nd\n", "a\nB\nc\nd\ne\n")
    assert [(op.tag, op.a_start, op.a_end, op.b_start, op.b_end) for op in d.ops] == [
        ("equal", 0, 1, 0, 1),
        ("replace", 1, 2, 1, 2),
        ("equal", 2, 4, 2, 4),
        ("insert", 4, 4, 4, 5),
    ]
    assert [(op.a_line, op.b_line) for op in d.ops] == [(1, 1), (2, 2), (3, 3), (5, 5)]
    assert d.counts == {"equal": 2, "insert": 1, "delete": 0, "replace": 1}
    assert (d.units_added, d.units_removed) == (2, 1)
    assert d.stats["a_lines"] == 4 and d.stats["b_lines"] == 5
    assert 0.0 < d.similarity < 1.0


def test_delete_only_diff():
    d = td.diff_text("keep\ndrop\nkeep too\n", "keep\nkeep too\n")
    assert [op.tag for op in d.ops] == ["equal", "delete", "equal"]
    assert d.a_units[d.ops[1].a_start] == "drop"
    assert (d.units_added, d.units_removed) == (0, 1)


@pytest.mark.parametrize("mode", td.MODES)
def test_opcodes_rebuild_second_text(mode):
    a = "GET /api/users/1\nHost: example.test\n\nalpha beta gamma\nlast line\n"
    b = "GET /api/users/2\nHost: example.test\nX-New: 1\n\nalpha gamma delta\n"
    d = td.diff_text(a, b, mode=mode)
    assert d.mode == mode
    assert _apply(d) == list(d.b_units)
    # Opcodes cover both sequences without gaps.
    assert d.ops[0].a_start == 0 and d.ops[0].b_start == 0
    for left, right in zip(d.ops, d.ops[1:]):
        assert left.a_end == right.a_start and left.b_end == right.b_start
    assert d.ops[-1].a_end == len(d.a_units) and d.ops[-1].b_end == len(d.b_units)


def test_empty_and_none_inputs():
    both_empty = td.diff_text("", "")
    assert both_empty.identical and both_empty.ops == () and both_empty.similarity == 1.0
    d = td.diff_text(None, "x\n")
    assert [op.tag for op in d.ops] == ["insert"]
    assert d.similarity == 0.0
    assert td.diff_text("x\n", None).ops[0].tag == "delete"


def test_bytes_input_is_decoded_as_utf8():
    assert td.diff_text("caf\u00e9\n".encode("utf-8"), "caf\u00e9\n").identical is True
    # Invalid UTF-8 must not raise.
    d = td.diff_text(b"\xff\xfe broken", "plain")
    assert d.has_changes is True


def test_line_ending_only_difference_is_reported_as_such():
    d = td.diff_text("a\r\nb\r\n", "a\nb\n")
    assert d.identical is False
    assert d.has_changes is False
    assert d.similarity == 1.0
    assert any("line endings" in note for note in d.notes)


def test_disjoint_texts_have_zero_similarity():
    d = td.diff_text("aaa\nbbb\n", "ccc\nddd\n")
    assert d.similarity == 0.0
    assert [op.tag for op in d.ops] == ["replace"]


def test_word_mode_marks_changed_words():
    d = td.diff_text("the quick brown fox", "the slow brown fox jumps", mode="word")
    assert d.mode == "word" and d.requested_mode == "word"
    assert "".join(d.a_units) == "the quick brown fox"
    assert "".join(d.b_units) == "the slow brown fox jumps"
    out = td.render_unified(d)
    assert "-the [-quick-] brown fox\n" in out
    assert "+the {+slow+} brown fox{+ jumps+}\n" in out


def test_char_mode_small_input():
    d = td.diff_text("kitten", "sitting", mode="char")
    assert d.mode == "char"
    assert d.a_units == tuple("kitten") and d.b_units == tuple("sitting")
    assert [op.tag for op in d.ops] == ["replace", "equal", "replace", "equal", "insert"]
    assert "{+s+}itt{+i+}n{+g+}" in td.render_unified(d)


def test_intraline_highlights_for_replaced_line():
    d = td.diff_text("The user alice has role admin\nsame\n", "The user bob has role admin\nsame\n")
    assert d.ops[0].tag == "replace" and d.ops[0].refined is True
    assert len(d.highlights) == 1
    pair = d.highlights[0]
    assert (pair.a_index, pair.b_index) == (0, 0)
    assert [text for changed, text in pair.a_segments if changed] == ["alice"]
    assert [text for changed, text in pair.b_segments if changed] == ["bob"]
    assert "".join(text for _c, text in pair.a_segments) == "The user alice has role admin"
    assert 0.5 < pair.similarity < 1.0


def test_appended_word_is_the_only_highlight():
    d = td.diff_text("alpha beta gamma", "alpha beta gamma delta")
    pair = d.highlights[0]
    assert all(not changed for changed, _t in pair.a_segments)
    assert [text.strip() for changed, text in pair.b_segments if changed] == ["delta"]


def test_replaced_block_pairs_similar_lines():
    a = "user id 17 name alice\nrole viewer for project apollo\n"
    b = "role editor for project apollo\nuser id 17 name bob\nextra line here\n"
    d = td.diff_text(a, b)
    paired = {(p.a_index, p.b_index) for p in d.highlights}
    # Lines are paired by content, not by position.
    assert (0, 1) in paired or (1, 0) in paired


def test_ignore_whitespace_and_case():
    plain = td.diff_text("Hello   World\n", "hello world\n")
    assert plain.has_changes is True
    d = td.diff_text("Hello   World\n", "hello world\n", ignore=["whitespace", "case"])
    assert d.has_changes is False
    assert set(d.ignore) == {"case", "whitespace"}
    only_case = td.diff_text("Hello   World\n", "hello world\n", ignore="case")
    assert only_case.has_changes is True


def test_ignore_volatile_masks_per_request_values():
    a = "id " + UUID_A + " at 2026-12-11T10:00:00Z\nbalance 100\n"
    b = "id " + UUID_B + " at 2026-12-11T10:00:09Z\nbalance 100\n"
    assert td.diff_text(a, b).has_changes is True
    d = td.diff_text(a, b, ignore=["volatile"])
    assert d.has_changes is False
    assert d.volatile["a"] == {"timestamp": 1, "uuid": 1}
    assert d.volatile["b"] == {"timestamp": 1, "uuid": 1}
    assert "«uuid»" in d.a_units[0]


def test_ignore_volatile_keeps_real_difference():
    a = "id " + UUID_A + "\nbalance 100\n"
    b = "id " + UUID_B + "\nbalance 250\n"
    d = td.diff_text(a, b, ignore=["volatile"])
    changed = [op for op in d.ops if op.tag != "equal"]
    assert len(changed) == 1
    assert d.a_units[changed[0].a_start] == "balance 100"
    assert d.b_units[changed[0].b_start] == "balance 250"


@pytest.mark.parametrize("call", [
    lambda: td.diff_text(1, "x"),
    lambda: td.diff_text("x", ["y"]),
    lambda: td.diff_text("a", "b", mode="sentence"),
    lambda: td.diff_text("a", "b", context=-1),
    lambda: td.diff_text("a", "b", context=True),
    lambda: td.diff_text("a", "b", context="3"),
    lambda: td.diff_text("a", "b", ignore=["nope"]),
    lambda: td.diff_text("a", "b", ignore=["volatile"], volatile_rules=["nope"]),
])
def test_invalid_arguments_raise_documented_error(call):
    with pytest.raises(td.TextDiffError):
        call()


def test_error_type_is_a_value_error():
    assert issubclass(td.TextDiffError, ValueError)


def test_determinism_of_results_and_renders():
    a = HTML_A
    b = HTML_A2.replace("100 EUR", "250 EUR")
    first = td.diff_text(a, b, ignore=["volatile"])
    second = td.diff_text(a, b, ignore=["volatile"])
    assert first == second
    assert _all_output(first) == _all_output(second)


def test_to_dict_is_json_serialisable_and_caps_ops():
    a = "\n".join(f"line {i}" for i in range(40))
    b = "\n".join(f"line {i}" if i % 4 else f"LINE {i}" for i in range(40))
    d = td.diff_text(a, b)
    full = d.to_dict()
    json.dumps(full)
    assert full["ops_truncated"] is False
    assert full["mode"] == "line" and full["counts"] == d.counts
    # Unit text is included for changed ops only.
    assert all(("a" in op) == (op["tag"] != "equal") for op in full["ops"])
    short = d.to_dict(max_ops=3)
    assert len(short["ops"]) == 3 and short["ops_truncated"] is True


# ---------------------------------------------------------------------------
# diff_text: guards
# ---------------------------------------------------------------------------

def test_char_mode_falls_back_to_word_above_size_threshold():
    a = "word " * 3000
    b = "word " * 2999 + "other "
    d = td.diff_text(a, b, mode="char")
    assert d.requested_mode == "char"
    assert d.mode == "word"
    assert any("char mode" in note for note in d.notes)
    assert _apply(d) == list(d.b_units)


def test_word_mode_falls_back_to_line_above_size_threshold():
    a = "\n".join(f"row {i} value" for i in range(20_000))
    b = a.replace("row 777 value", "row 777 changed")
    assert len(a) + len(b) > 400_000
    d = td.diff_text(a, b, mode="word")
    assert d.requested_mode == "word" and d.mode == "line"
    assert any("word mode" in note for note in d.notes)
    assert (d.units_added, d.units_removed) == (1, 1)
    assert d.ops[1].a_line == 778


def test_char_request_can_fall_through_to_line():
    a = "\n".join(f"row {i} value" for i in range(20_000))
    d = td.diff_text(a, a + "\ntail", mode="char")
    assert d.mode == "line"
    assert [note for note in d.notes if "char mode" in note]
    assert [note for note in d.notes if "word mode" in note]


def test_budget_exhaustion_falls_back_to_coarser_mode(monkeypatch):
    monkeypatch.setattr(td, "_ALIGN_BUDGET", 50)
    d = td.diff_text("ab" * 300, "ba" * 300 + "x", mode="char")
    assert d.mode != "char"
    assert any("budget" in note for note in d.notes)
    assert _apply(d) == list(d.b_units)


def test_budget_exhaustion_in_line_mode_gives_coarse_but_valid_diff(monkeypatch):
    monkeypatch.setattr(td, "_ALIGN_BUDGET", 200)
    a = "\n".join("x" if i % 2 else "y" for i in range(3000))
    b = "\n".join("y" if i % 3 else "x" for i in range(3000))
    d = td.diff_text(a, b)
    assert d.mode == "line"
    assert d.coarse >= 1
    assert any("budget" in note for note in d.notes)
    assert _apply(d) == list(d.b_units)


def test_budgeted_matcher_charges_and_stops():
    budget = td._Budget(10)
    with pytest.raises(td._OverBudget):
        td._BudgetedMatcher(["a"] * 50, ["a"] * 50, budget, autojunk=False).get_matching_blocks()
    roomy = td._Budget(1_000_000)
    blocks = td._BudgetedMatcher(list("abcd"), list("abxd"), roomy, autojunk=False).get_opcodes()
    assert [tag for tag, *_ in blocks] == ["equal", "replace", "equal"]
    assert roomy.left < 1_000_000


def test_very_long_line_is_chunked_and_line_numbers_stay_exact():
    long_a = "<td>cell</td>" * 2000          # one 26k-character line
    long_b = long_a.replace("cell", "CELL", 1)
    d = td.diff_text("first\n" + long_a + "\nlast\n", "first\n" + long_b + "\nlast\n")
    assert max(len(unit) for unit in d.a_units) <= td.MAX_LINE_CHARS
    assert any("chunks" in note for note in d.notes)
    assert d.stats["a_lines"] == 3 and d.stats["a_units"] > 3
    assert d.a_lines[0] == 1 and d.a_lines[-1] == 3
    assert set(d.a_lines[1:-1]) == {2}
    changed = [op for op in d.ops if op.tag != "equal"]
    assert len(changed) == 1 and changed[0].a_line == 2
    assert "".join(d.a_units[1:-1]) == long_a


def test_input_beyond_cap_is_cut_and_flagged():
    big = "x\n" * (td.MAX_TEXT_CHARS // 2 + 10)
    d = td.diff_text(big, "x\n")
    assert d.truncated is True
    assert any(str(td.MAX_TEXT_CHARS) in note for note in d.notes)
    assert d.stats["a_chars"] <= td.MAX_TEXT_CHARS


def test_unit_cap_is_flagged():
    many = "\n".join("l" for _ in range(td.MAX_UNITS + 50))
    d = td.diff_text(many, many + "\nz")
    assert len(d.a_units) <= td.MAX_UNITS
    assert d.truncated is True


HOSTILE = {
    "two-symbol lines": ("a\nb\n" * 250_000, "b\na\n" * 250_000),
    "one long line": ("ab" * 500_000, "ba" * 500_000),
    "reversed": ("\n".join(str(i) for i in range(150_000)),
                 "\n".join(str(i) for i in range(150_000, 0, -1))),
    "delimiters": ("<>;,}" * 200_000, ";,}<>" * 200_000),
    "token shapes": (("eyJ" + "a" * 37 + ". ") * 24_000, ("csrf_token=" + "f" * 30 + "&") * 24_000),
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
@pytest.mark.parametrize("mode", ["line", "char"])
def test_performance_guard_hostile_megabyte(name, mode):
    a, b = HOSTILE[name]
    assert len(a) >= 900_000 and len(b) >= 900_000
    start = time.perf_counter()
    d = td.diff_text(a, b, mode=mode)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"{name}/{mode} took {elapsed:.2f}s"
    assert d.mode == "line"          # char and word requests fell back
    assert _apply(d) == list(d.b_units)


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_performance_guard_all_options_and_renderers(name):
    # One megabyte of hostile input in total, every option on, every renderer.
    a, b = (side[:500_000] for side in HOSTILE[name])
    start = time.perf_counter()
    d = td.diff_text(a, b, mode="word", ignore=["volatile", "whitespace", "case"])
    td.render_unified(d)
    td.render_side_by_side(d)
    td.render_html(d)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"{name} took {elapsed:.2f}s"


# ---------------------------------------------------------------------------
# Redaction in text diffs
# ---------------------------------------------------------------------------

def test_password_and_api_key_never_appear_in_output():
    a = f"user=alice&password={PASSWORD}&note=first\nkey {API_KEY}\naws {AWS_ID}\n"
    b = f"user=alice&password={PASSWORD}&note=second\nkey {API_KEY}\naws {AWS_ID}\n"
    for mode in td.MODES:
        d = td.diff_text(a, b, mode=mode)
        out = _all_output(d)
        assert PASSWORD not in out
        assert API_KEY not in out
        assert AWS_ID not in out
        assert d.redactions >= 3
        assert d.has_changes is True
    assert "redacted" in _all_output(td.diff_text(a, b))


def test_changed_secret_is_still_a_visible_change():
    a = "Authorization: Bearer " + JWT_A + "\nbody\n"
    b = "Authorization: Bearer " + JWT_B + "\nbody\n"
    d = td.diff_text(a, b)
    out = _all_output(d)
    assert JWT_A not in out and JWT_B not in out
    assert d.has_changes is True
    # The masked forms carry different ordinals, so the reviewer sees a change.
    assert d.a_units[0] != d.b_units[0]
    assert d.a_units[0].startswith("Authorization: ")


def test_same_secret_on_both_sides_is_not_a_change():
    a = f"token={SESSION_A}\nvalue 1\n"
    b = f"token={SESSION_A}\nvalue 2\n"
    d = td.diff_text(a, b)
    assert d.a_units[0] == d.b_units[0]
    assert SESSION_A not in _all_output(d)
    assert (d.units_added, d.units_removed) == (1, 1)


def test_cookie_header_lines_are_masked_per_cookie():
    a = f"Cookie: sid={SESSION_A}; theme=dark\n"
    b = f"Cookie: sid={SESSION_B}; theme=dark\n"
    d = td.diff_text(a, b)
    out = _all_output(d)
    assert SESSION_A not in out and SESSION_B not in out
    assert "sid=" in d.a_units[0]


def test_redaction_opt_out_shows_raw_text():
    d = td.diff_text(f"password={PASSWORD}", f"password={PASSWORD}x", redact_secrets=False)
    assert d.redactions == 0
    assert PASSWORD in "".join(d.a_units)


def test_private_use_sentinels_in_input_cannot_forge_a_mask():
    hostile = "\ue0001\ue001 " + f"password={PASSWORD}"
    d = td.diff_text(hostile + " x\n", hostile + " y\n")
    out = _all_output(d)
    assert PASSWORD not in out
    assert "\ue000" not in out and "\ue001" not in out


# ---------------------------------------------------------------------------
# normalise_volatile
# ---------------------------------------------------------------------------

VOLATILE_CASES = [
    ("id " + UUID_A + " end", "id «uuid» end", "uuid"),
    ("at 2026-12-11T10:00:00Z end", "at «timestamp» end", "timestamp"),
    ("at 2026-12-11 10:00:00 end", "at «timestamp» end", "timestamp"),
    ("on 2026-12-11 end", "on «date» end", "date"),
    ("clock 10:00:59 end", "clock «time» end", "time"),
    ("Date: Fri, 11 Dec 2026 10:00:00 GMT", "Date: «date»", "date"),
    ("Age: 3600", "Age: «age»", "age"),
    ('ETag: W/"5f3c-1a2b"', "ETag: «etag»", "etag"),
    ("X-Request-Id: 7f3a9c2e1b", "X-Request-Id: «request-id»", "request-id"),
    ("Set-Cookie: sid=abcdef123456; Path=/; HttpOnly",
     "Set-Cookie: sid=«cookie»; Path=/; HttpOnly", "cookie"),
    ('<meta name="csrf-token" content="Zm9vYmFyYmF6">',
     '<meta name="csrf-token" content="«csrf»">', "csrf"),
    ('<input type="hidden" name="_token" value="q1w2e3r4t5y6">',
     '<input type="hidden" name="_token" value="«csrf»">', "csrf"),
    ('<input type="hidden" name="__VIEWSTATE" value="dDwtMTIzNDU2Nzg5MDs7Pg==">',
     '<input type="hidden" name="__VIEWSTATE" value="«form-token»">', "form-token"),
    ('<script nonce="rAnd0mN0nce">x</script>', '<script nonce="«nonce»">x</script>', "nonce"),
    ('<link href="/app.css?v=20261211">', '<link href="/app.css?v=«cache-buster»">', "cache-buster"),
    ('{"ts": 1765447200}', '{"ts": «epoch»}', "epoch"),
    ('{"request_id": "req-99887766"}', '{"request_id": "«request-id»"}', "request-id"),
    ("md5 d41d8cd98f00b204e9800998ecf8427e end", "md5 «hex» end", "hex"),
    ("blob QWxhZGRpbjpvcGVuIHNlc2FtZSBhbmQgc29tZSBtb3JlIGJ5dGVzIDEyMzQ1Njc4OTA= end",
     "blob «b64» end", "b64"),
    ("jwt " + JWT_A + " end", "jwt «jwt» end", "jwt"),
]


@pytest.mark.parametrize("text, expected, kind", VOLATILE_CASES)
def test_normalise_volatile_rule(text, expected, kind):
    out, counts = td.normalise_volatile(text)
    assert out == expected
    assert counts == {kind: 1}


def test_normalise_counts_are_sorted_and_summed():
    text = "\n".join(case[0] for case in VOLATILE_CASES)
    out, counts = td.normalise_volatile(text)
    assert list(counts) == sorted(counts)
    assert sum(counts.values()) == len(VOLATILE_CASES)
    assert counts["timestamp"] == 2 and counts["csrf"] == 2 and counts["request-id"] == 2
    # Masking never changes the number of lines.
    assert out.count("\n") == text.count("\n")


def test_normalise_rule_selection():
    text = "id " + UUID_A + " at 2026-12-11T10:00:00Z"
    out, counts = td.normalise_volatile(text, rules=["uuid"])
    assert counts == {"uuid": 1}
    assert "2026-12-11T10:00:00Z" in out
    assert td.normalise_volatile(text, rules=[]) == (text, {})
    with pytest.raises(td.TextDiffError):
        td.normalise_volatile(text, rules=["uuid", "bogus"])
    with pytest.raises(td.TextDiffError):
        td.normalise_volatile(12345)


def test_normalise_is_idempotent():
    text = HTML_A + "\n" + "\n".join(case[0] for case in VOLATILE_CASES)
    once, counts = td.normalise_volatile(text)
    assert sum(counts.values()) > len(VOLATILE_CASES)
    twice, again = td.normalise_volatile(once)
    assert twice == once
    # Placeholders are not counted a second time.
    assert again == {}


def test_normalise_makes_two_captures_of_one_page_equal():
    first, counts_a = td.normalise_volatile(HTML_A)
    second, counts_b = td.normalise_volatile(HTML_A2)
    assert first == second
    assert counts_a == counts_b
    assert set(counts_a) >= {"csrf", "nonce", "cache-buster", "timestamp", "uuid"}


def test_normalise_leaves_ordinary_text_alone():
    text = ("Order 12345 shipped to 42 Main Street. Version 1.2.3, colour #ff8800, "
            "word deadbeef, price 19.99 EUR, phone 555-0100, path /api/v2/users/17.")
    assert td.normalise_volatile(text) == (text, {})
    assert td.normalise_volatile("") == ("", {})
    assert td.normalise_volatile(None) == ("", {})


def test_normalise_bytes_and_placeholder_rule_names():
    out, counts = td.normalise_volatile(("id " + UUID_A).encode("ascii"))
    assert out == "id «uuid»" and counts == {"uuid": 1}
    assert "uuid" in td.VOLATILE_RULES and "set-cookie" in td.VOLATILE_RULES


@pytest.mark.parametrize("payload", [
    "2026-12-11T10:00:00" * 50_000,
    "a" * 1_000_000,
    ("csrf" + " " * 20) * 40_000,
    "<input " * 140_000,
    "=" * 500_000 + "-" * 500_000,
    ("0123456789abcdef" * 4 + "-") * 15_000,
    "Set-Cookie: " * 80_000,
])
def test_normalise_performance_guard(payload):
    start = time.perf_counter()
    out, counts = td.normalise_volatile(payload)
    assert time.perf_counter() - start < 2.0
    assert isinstance(out, str) and isinstance(counts, dict)


# ---------------------------------------------------------------------------
# diff_headers
# ---------------------------------------------------------------------------

def test_headers_are_case_and_order_insensitive():
    a = {"Content-Type": "text/html", "X-Frame-Options": "DENY", "Server": "nginx"}
    b = [("server", "nginx"), ("x-frame-options", "DENY"), ("CONTENT-TYPE", "text/html")]
    h = td.diff_headers(a, b)
    assert h.identical is True and h.equivalent is True and h.total == 0
    assert h.unchanged == 3


def test_headers_added_removed_changed():
    h = td.diff_headers({"X-A": "1", "Server": "nginx", "X-Same": "s"},
                        {"X-B": "2", "Server": "apache", "X-Same": "s"})
    assert [(c.name, c.new) for c in h.added] == [("x-b", ("2",))]
    assert [(c.name, c.old) for c in h.removed] == [("x-a", ("1",))]
    assert [(c.name, c.old, c.new) for c in h.changed] == [("server", ("nginx",), ("apache",))]
    assert h.total == 3 and h.equivalent is False
    assert [c.kind for c in h.added + h.removed + h.changed] == ["added", "removed", "changed"]


def test_multi_valued_headers_compare_as_multisets():
    same = td.diff_headers([("Vary", "Accept"), ("Vary", "Origin")],
                           [("vary", "Origin"), ("VARY", "Accept")])
    assert same.total == 0
    more = td.diff_headers([("Link", "</a>")], [("Link", "</a>"), ("Link", "</a>")])
    assert [(c.name, c.old, c.new) for c in more.changed] == [("link", ("</a>",), ("</a>", "</a>"))]
    listed = td.diff_headers({"X-A": ["1", "2"]}, {"X-A": ["2", "1"]})
    assert listed.total == 0


def test_volatile_headers_are_ignored_by_default_only():
    a = {"Date": "Fri, 11 Dec 2026 10:00:00 GMT", "Age": "1", "ETag": '"a1"',
         "X-Request-Id": "abc123", "Content-Length": "10", "Server": "nginx"}
    b = {"Date": "Fri, 11 Dec 2026 10:00:09 GMT", "Age": "9", "ETag": '"b2"',
         "X-Request-Id": "def456", "Content-Length": "12", "Server": "nginx"}
    h = td.diff_headers(a, b)
    assert h.total == 0 and h.equivalent is True and h.identical is False
    assert set(h.ignored) == {"age", "content-length", "date", "etag", "x-request-id"}
    assert list(h.ignored) == sorted(h.ignored)
    strict = td.diff_headers(a, b, ignore_volatile=False)
    assert {c.name for c in strict.changed} == {"age", "content-length", "date", "etag",
                                                "x-request-id"}
    assert strict.ignored == ()


def test_volatile_parts_inside_header_values_are_ignored():
    h = td.diff_headers({"Location": "/next?cb=1765447200"}, {"Location": "/next?cb=1765447999"})
    assert h.total == 0 and "location" in h.ignored
    real = td.diff_headers({"Location": "/login?cb=1765447200"}, {"Location": "/home?cb=1765447999"})
    assert [c.name for c in real.changed] == ["location"]


def test_sensitive_header_values_are_redacted():
    a = {"Authorization": "Bearer " + JWT_A, "Cookie": "sid=" + SESSION_A,
         "X-Api-Key": API_KEY, "Set-Cookie": "sid=" + SESSION_A + "; Path=/"}
    b = {"Authorization": "Bearer " + JWT_B, "Cookie": "sid=" + SESSION_B,
         "X-Api-Key": API_KEY + "x", "Set-Cookie": "sid=" + SESSION_B + "; Path=/"}
    h = td.diff_headers(a, b, ignore_volatile=False)
    blob = json.dumps(h.to_dict(), ensure_ascii=False)
    for secret in (JWT_A, JWT_B, SESSION_A, SESSION_B, API_KEY):
        assert secret not in blob
    assert {c.name for c in h.changed} == {"authorization", "cookie", "set-cookie", "x-api-key"}
    assert all(c.redacted for c in h.changed)
    # Cookie names and attributes stay readable.
    set_cookie = next(c for c in h.changed if c.name == "set-cookie")
    assert set_cookie.old[0].startswith("sid=") and set_cookie.old[0].endswith("; Path=/")


def test_set_cookie_value_change_is_volatile_by_default():
    h = td.diff_headers({"Set-Cookie": "sid=" + SESSION_A + "; Path=/"},
                        {"Set-Cookie": "sid=" + SESSION_B + "; Path=/"})
    assert h.total == 0 and h.ignored == ("set-cookie",)
    renamed = td.diff_headers({"Set-Cookie": "sid=" + SESSION_A}, {"Set-Cookie": "admin=" + SESSION_A})
    assert [c.name for c in renamed.changed] == ["set-cookie"]
    assert SESSION_A not in json.dumps(renamed.to_dict())


def test_raw_header_block_and_bytes_are_parsed():
    raw_a = "HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Frame-Options: DENY\r\n\r\nbody: ignored"
    raw_b = b"Server: apache\nx-frame-options: DENY\n"
    h = td.diff_headers(raw_a, raw_b)
    assert [(c.name, c.old, c.new) for c in h.changed] == [("server", ("nginx",), ("apache",))]
    assert h.unchanged == 1 and h.added == () and h.removed == ()


def test_malformed_headers_are_skipped_or_rejected():
    h = td.diff_headers([("A", "1"), "junk", ("B",), ("C", 3), ("D", None)], None)
    assert [c.name for c in h.removed] == ["a", "c", "d"]
    assert any("malformed" in note for note in h.notes)
    assert td.diff_headers(None, None).identical is True
    for bad in (5, 1.5, object()):
        with pytest.raises(td.TextDiffError):
            td.diff_headers(bad, {})


def test_header_count_is_capped_with_a_note():
    many = [(f"X-H{i}", "v") for i in range(3000)]
    h = td.diff_headers(many, many)
    assert h.unchanged == 2000
    assert any("2000" in note for note in h.notes)


def test_header_diff_to_dict_shape():
    out = td.diff_headers({"A": "1"}, {"A": "2", "B": "3"}).to_dict()
    assert set(out) == {"added", "removed", "changed", "ignored", "unchanged", "total",
                        "equivalent", "identical", "notes"}
    assert out["changed"][0] == {"name": "a", "kind": "changed", "old": ["1"], "new": ["2"],
                                 "redacted": False}
    json.dumps(out)


# ---------------------------------------------------------------------------
# diff_responses
# ---------------------------------------------------------------------------

def test_verdict_identical():
    r = td.diff_responses(_resp(HTML_A), _resp(HTML_A))
    assert r.verdict == "identical"
    assert r.body_identical is True and r.status_changed is False
    assert r.length_delta == 0 and r.word_delta == 0
    assert r.similarity == 1.0


def test_verdict_identical_ignoring_volatile():
    a = _resp(HTML_A, headers={"Content-Type": "text/html", "Date": "Fri, 11 Dec 2026 10:00:00 GMT"})
    b = _resp(HTML_A2, headers={"Content-Type": "text/html", "Date": "Fri, 11 Dec 2026 10:00:07 GMT"})
    r = td.diff_responses(a, b)
    assert r.verdict == "identical-ignoring-volatile"
    assert r.body_kind == "html"
    assert r.body_identical is False
    assert any("volatile" in reason for reason in r.reasons)
    assert r.body.has_changes is False


def test_verdict_minor_differences():
    r = td.diff_responses(_resp(HTML_A), _resp(HTML_A2.replace("100 EUR", "250 EUR")))
    assert r.verdict == "minor-differences"
    assert r.similarity >= 0.9
    assert r.html.visible_changed is True
    assert any("visible text" in reason for reason in r.reasons)


def test_verdict_different_on_status_change():
    r = td.diff_responses(_resp("same body", status=200), _resp("same body", status=403))
    assert r.verdict == "different"
    assert r.status_changed is True and (r.status_a, r.status_b) == (200, 403)
    assert "status 200 -> 403" in r.reasons
    assert r.body_identical is True


def test_verdict_different_on_body():
    a = _resp("Welcome back, here is your dashboard\nitems: 1 2 3\n", headers={})
    b = _resp("Access denied\nPlease sign in to continue\n", headers={})
    r = td.diff_responses(a, b)
    assert r.verdict == "different"
    assert r.body_kind == "text"
    assert r.similarity < 0.9
    assert r.length_a == len(a["body"]) and r.length_b == len(b["body"])
    assert r.length_delta == r.length_b - r.length_a
    assert r.word_delta == r.words_b - r.words_a == 6 - 9


def test_verdict_not_comparable_for_malformed_responses():
    for a, b in (("text", _resp("x")), (_resp("x"), None), (_resp("x"), {"status": 200, "headers": 7}),
                 (_resp(12345), _resp("x")), ([1, 2], [1, 2])):
        r = td.diff_responses(a, b)
        assert r.verdict == "not-comparable"
        assert r.reasons and r.body is None
        json.dumps(r.to_dict())


def test_verdict_not_comparable_for_different_binary_bodies():
    a = _resp(b"\x89PNG\x00\x01\x02\xff" * 40, headers={"Content-Type": "image/png"})
    b = _resp(b"\x89PNG\x00\x01\x03\xff" * 40, headers={"Content-Type": "image/png"})
    r = td.diff_responses(a, b)
    assert r.verdict == "not-comparable" and r.body_kind == "binary"
    assert any("binary" in reason for reason in r.reasons)
    assert td.diff_responses(a, dict(a)).verdict == "identical"


def test_every_verdict_is_documented_and_wording_is_factual():
    cases = [
        td.diff_responses(_resp(HTML_A), _resp(HTML_A)),
        td.diff_responses(_resp(HTML_A), _resp(HTML_A2)),
        td.diff_responses(_resp(HTML_A), _resp(HTML_A2.replace("100 EUR", "250 EUR"))),
        td.diff_responses(_resp("a"), _resp("b", status=500)),
        td.diff_responses("x", "y"),
    ]
    assert {r.verdict for r in cases} == set(td.VERDICTS)
    for r in cases:
        assert r.disclaimer == td.DISCLAIMER
        assert r.to_dict()["disclaimer"] == td.DISCLAIMER
        text = " ".join(r.reasons).lower()
        for word in ("vulnerab", "exploit", "bypass", "idor", "unauthori"):
            assert word not in text
    assert "not an access-control or vulnerability verdict" in td.DISCLAIMER


def test_json_bodies_use_the_semantic_diff():
    headers = {"Content-Type": "application/json"}
    a = _resp(json.dumps({"id": 1, "user": "alice", "items": [1, 2, 3]}), headers=headers)
    b = _resp(json.dumps({"items": [1, 2, 3], "user": "alice", "id": 1}, indent=2), headers=headers)
    r = td.diff_responses(a, b)
    assert r.body_kind == "json"
    assert isinstance(r.json, jd.JsonDiff)
    assert r.json.total == 0
    # Key order and formatting are not differences.
    assert r.verdict == "identical"
    assert r.html is None


def test_json_value_changes_are_reported_with_counts():
    headers = {"Content-Type": "application/json"}
    a = _resp(json.dumps({"id": 1, "user": "alice", "role": "viewer", "items": [1, 2, 3]}),
              headers=headers)
    b = _resp(json.dumps({"id": 2, "user": "bob", "role": "admin", "items": [1, 2]}),
              headers=headers)
    r = td.diff_responses(a, b)
    assert r.verdict == "different"
    assert r.json.total >= 3
    assert any(reason.startswith("JSON:") for reason in r.reasons)
    assert r.to_dict()["json"]["total"] == r.json.total
    out = td.render_unified(r)
    assert '- "user": "alice"' in out and '+ "user": "bob"' in out


def test_json_volatile_only_difference():
    headers = {"Content-Type": "application/json"}
    a = _resp(json.dumps({"id": 7, "generated": "2026-12-11T10:00:00Z", "request_id": "r-1001"}),
              headers=headers)
    b = _resp(json.dumps({"id": 7, "generated": "2026-12-11T10:00:09Z", "request_id": "r-2002"}),
              headers=headers)
    r = td.diff_responses(a, b)
    assert r.verdict == "identical-ignoring-volatile"
    assert r.json.total == 0 and r.json.ignored_volatile == 2
    strict = td.diff_responses(a, b, options=td.ResponseDiffOptions(ignore_volatile=False))
    assert strict.verdict in ("minor-differences", "different")
    assert strict.json.total == 2


def test_json_identifier_change_stays_a_difference_and_is_explained():
    # The semantic JSON diff keeps UUID identifiers; the text view masks them.
    headers = {"Content-Type": "application/json"}
    a = _resp(json.dumps({"id": 7, "owner": UUID_A}), headers=headers)
    b = _resp(json.dumps({"id": 7, "owner": UUID_B}), headers=headers)
    r = td.diff_responses(a, b)
    assert r.json.total == 1
    assert r.verdict in ("minor-differences", "different")
    assert r.body.has_changes is False
    assert any("masked as volatile in the text view" in reason for reason in r.reasons)


def test_json_detected_without_content_type_and_broken_json_falls_back():
    a = _resp('{"a": 1, "b": [1, 2]}', headers={})
    assert td.diff_responses(a, _resp('{"b": [1, 2], "a": 1}', headers={})).body_kind == "json"
    broken = td.diff_responses(a, _resp('{"a": 1, "b": [1, 2', headers={}))
    assert broken.body_kind == "text" and broken.json is None
    assert broken.verdict in ("minor-differences", "different")


def test_html_markup_change_is_separated_from_visible_text():
    a = _resp('<html><body><div class="main"><p>Hello world</p></div></body></html>')
    b = _resp('<html><body><div class="main admin" data-x="1"><p>Hello world</p></div></body></html>')
    r = td.diff_responses(a, b)
    assert r.body_kind == "html"
    assert r.html.visible_changed is False
    assert r.html.markup_changed is True
    assert any("markup" in reason for reason in r.reasons)
    assert 'class="main admin"' in td.render_unified(r.html.markup)


def test_html_visible_text_change_is_reported():
    a = _resp("<html><head><title>Orders</title></head><body><p>You have 3 orders</p></body></html>")
    b = _resp("<html><head><title>Orders</title></head><body><p>You have 0 orders</p></body></html>")
    r = td.diff_responses(a, b)
    assert r.html.visible_changed is True
    assert r.html.markup_changed is False
    assert (r.html.title_a, r.html.title_b) == ("Orders", "Orders")
    visible = td.render_unified(r.html.visible)
    assert "-You have 3 orders" in visible and "+You have 0 orders" in visible
    out = r.html.to_dict()
    assert out["visible_changed"] is True and out["markup_changed"] is False


def test_html_script_content_is_summarised_not_shown():
    a = _resp("<html><body><p>hi</p><script>var secretFlag = 1;</script></body></html>")
    b = _resp("<html><body><p>hi</p><script>var secretFlag = 2;</script></body></html>")
    r = td.diff_responses(a, b)
    assert r.html.visible_changed is False and r.html.markup_changed is True
    markup = td.render_unified(r.html.markup)
    assert "#script content:" in markup and "sha256" in markup
    assert "secretFlag" not in markup


@pytest.mark.parametrize("tail", [
    "<![x[", "<!-- never closed", "<a <b <c", "<" * 5000, "<![CDATA[" * 100,
    "&#xfffffff;" * 10, "<script>" * 1000, "</" * 3000, "<p " + 'a="' * 2000, "\x00<\ud7ff>",
])
def test_malformed_html_never_raises(tail):
    a = _resp("<html><body><p>one</p>" + tail)
    b = _resp("<html><body><p>two</p>" + tail)
    r = td.diff_responses(a, b)
    assert r.verdict in td.VERDICTS
    assert r.body.has_changes is True
    json.dumps(r.to_dict())
    td.render_html(r)
    assert isinstance(td.fingerprint_response(a)["structure_hash"], str)


def test_declared_single_byte_charset_is_honoured_for_bytes():
    headers = {"Content-Type": "text/plain; charset=ISO-8859-1"}
    a = _resp("caf\u00e9 au lait".encode("latin-1"), headers=headers)
    b = _resp("caf\u00e9 au lait", headers=headers)
    r = td.diff_responses(a, b)
    assert r.body.has_changes is False
    assert r.verdict == "identical"


def test_response_options_are_validated_and_applied():
    with pytest.raises(td.TextDiffError):
        td.diff_responses(_resp("a"), _resp("b"), options={"mode": "word"})
    for kwargs in ({"mode": "x"}, {"minor_threshold": 2}, {"context": -1},
                   {"volatile_rules": ["bogus"]}):
        with pytest.raises(td.TextDiffError):
            td.ResponseDiffOptions(**kwargs)
    words = td.diff_responses(_resp("alpha beta", headers={}), _resp("alpha gamma", headers={}),
                              options=td.ResponseDiffOptions(mode="word"))
    assert words.body.mode == "word"
    strict = td.diff_responses(_resp("a b c d e f g h i j", headers={}),
                               _resp("a b c d e f g h i X", headers={}),
                               options=td.ResponseDiffOptions(minor_threshold=1.0))
    assert strict.verdict == "different"


def test_response_diff_never_leaks_credentials():
    headers_a = {"Content-Type": "text/html", "Authorization": "Bearer " + JWT_A,
                 "Set-Cookie": "sid=" + SESSION_A + "; HttpOnly"}
    headers_b = {"Content-Type": "text/html", "Authorization": "Bearer " + JWT_B,
                 "Set-Cookie": "sid=" + SESSION_B + "; HttpOnly"}
    form = '<form><input type="password" name="pw" value="{}"><p>api_key={}</p></form>'
    a = _resp("<html><body>" + form.format(PASSWORD, API_KEY) + "<p>one</p></body></html>",
              headers=headers_a)
    b = _resp("<html><body>" + form.format(PASSWORD, API_KEY) + "<p>two</p></body></html>",
              headers=headers_b)
    for options in (None, td.ResponseDiffOptions(ignore_volatile=False),
                    td.ResponseDiffOptions(mode="word")):
        r = td.diff_responses(a, b, options=options)
        out = _all_output(r) + _all_output(r.html.visible) + _all_output(r.html.markup)
        for secret in (JWT_A, JWT_B, SESSION_A, SESSION_B, PASSWORD, API_KEY):
            assert secret not in out
        assert r.body.has_changes is True


def test_response_to_dict_shape_and_determinism():
    a, b = _resp(HTML_A), _resp(HTML_A2.replace("Welcome Alice", "Welcome Bob"))
    first = td.diff_responses(a, b).to_dict()
    second = td.diff_responses(a, b).to_dict()
    assert first == second
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    for key in ("verdict", "reasons", "status_a", "status_b", "status_changed", "headers",
                "body_kind", "body", "similarity", "length_a", "length_b", "length_delta",
                "words_a", "words_b", "word_delta", "disclaimer"):
        assert key in first
    assert first["length_delta"] == first["length_b"] - first["length_a"]


def test_responses_without_status_or_body_are_handled():
    r = td.diff_responses({}, {})
    assert r.verdict == "identical" and r.body_kind == "empty"
    assert any("status" in reason for reason in r.reasons)
    odd = td.diff_responses({"status": "200", "body": None}, {"status": 200.0, "body": ""})
    assert odd.verdict in td.VERDICTS


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------

XSS = '<script>alert(1)</script><img src=x onerror="alert(2)">&amp;\'"'
ALLOWED_TAG_RE = re.compile(
    r'</?(?:div|table|tbody|tr|td|p|del|ins)(?: (?:class|colspan|data-mode|data-similarity)'
    r'="[a-z0-9. -]*")*>'
)


@pytest.mark.parametrize("mode", td.MODES)
def test_render_html_escapes_untrusted_markup(mode):
    d = td.diff_text("safe line\n" + XSS + "\nend\n", "safe line\n" + XSS + " changed\nend\n",
                     mode=mode)
    out = td.render_html(d)
    assert "<script" not in out.lower()
    assert "<img" not in out.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in out
    assert "onerror=&quot;" in out
    # After removing the fixed tags this renderer emits, no markup is left.
    rest = ALLOWED_TAG_RE.sub("", out)
    assert "<" not in rest and ">" not in rest


def test_render_html_of_response_with_script_body():
    a = _resp("<html><body><script>alert('a')</script><p>x</p></body></html>")
    b = _resp("<html><body><script>alert('b')</script><p>y</p></body></html>")
    r = td.diff_responses(a, b)
    for out in (td.render_html(r), td.render_html(r.html.visible), td.render_html(r.html.markup)):
        assert "<script" not in out.lower()
        rest = ALLOWED_TAG_RE.sub("", out)
        assert "<" not in rest and ">" not in rest


def test_render_html_marks_changed_words_and_rows():
    d = td.diff_text("The user alice has role admin\nkept\n", "The user bob has role admin\nkept\n")
    out = td.render_html(d)
    assert out.startswith('<div class="raven-diff" data-mode="line"')
    assert "<del>alice</del>" in out and "<ins>bob</ins>" in out
    assert 'class="rd-replace"' in out and 'class="rd-equal"' in out
    assert "no differences" in td.render_html(td.diff_text("a", "a"))


def test_render_unified_hunks_and_context():
    a = "\n".join(f"line {i}" for i in range(1, 31))
    b = a.replace("line 5\n", "line five\n").replace("line 25\n", "line twenty-five\n")
    out = td.render_unified(td.diff_text(a, b, context=1))
    assert out.splitlines() == [
        "--- a", "+++ b",
        "@@ -4,3 +4,3 @@", " line 4", "-line 5", "+line five", " line 6",
        "@@ -24,3 +24,3 @@", " line 24", "-line 25", "+line twenty-five", " line 26",
    ]
    bare = td.render_unified(td.diff_text(a, b, context=0)).splitlines()
    assert bare == ["--- a", "+++ b", "@@ -5,1 +5,1 @@", "-line 5", "+line five",
                    "@@ -25,1 +25,1 @@", "-line 25", "+line twenty-five"]
    merged = td.render_unified(td.diff_text(a, b, context=30))
    assert merged.count("@@ -") == 1


def test_render_unified_makes_control_characters_inert():
    d = td.diff_text("a\x1b[31mred\x00\n", "b\x1b[31mred\x07\n")
    for out in (td.render_unified(d), td.render_side_by_side(d)):
        assert "\x1b" not in out and "\x00" not in out and "\x07" not in out


def test_render_side_by_side_layout_and_width():
    d = td.diff_text("same\nold value here\ngone\n", "same\nnew value here\nadded later\nmore\n")
    out = td.render_side_by_side(d, width=80)
    lines = out.splitlines()
    assert all(len(line) <= 80 for line in lines)
    assert any(" | " in line for line in lines)
    assert any("[-old-]" in line and "{+new+}" in line for line in lines)
    assert any(" > " in line for line in lines)
    only_left = td.render_side_by_side(td.diff_text("a\nb\n", "a\n"), width=80)
    assert any(line.rstrip().endswith(" <") for line in only_left.splitlines())


def test_render_side_by_side_width_is_clamped_and_validated():
    d = td.diff_text("x" * 500 + "\n", "y" * 500 + "\n")
    assert all(len(line) <= 60 for line in td.render_side_by_side(d, width=1).splitlines())
    assert all(len(line) <= 400 for line in td.render_side_by_side(d, width=10_000).splitlines())
    for bad in ("wide", None, 1.5, True):
        with pytest.raises(td.TextDiffError):
            td.render_side_by_side(d, width=bad)


def test_renderers_accept_response_diff_and_reject_other_objects():
    r = td.diff_responses(_resp("one\ntwo\n", headers={}), _resp("one\n2\n", headers={}))
    assert td.render_unified(r) == td.render_unified(r.body)
    assert td.render_side_by_side(r) == td.render_side_by_side(r.body)
    assert td.render_html(r) == td.render_html(r.body)
    for render in (td.render_unified, td.render_side_by_side, td.render_html):
        with pytest.raises(td.TextDiffError):
            render("not a diff")
        with pytest.raises(td.TextDiffError):
            render({"ops": []})
    empty = td.diff_responses("x", "y")
    assert "no text diff" in td.render_html(empty)


def test_render_output_is_capped_for_huge_diffs():
    a = "\n".join(f"a{i}" for i in range(20_000))
    b = "\n".join(f"b{i}" for i in range(20_000))
    d = td.diff_text(a, b)
    unified = td.render_unified(d)
    assert len(unified.splitlines()) < 9_000
    assert "output limited" in unified
    assert "output limited" in td.render_side_by_side(d)
    html_out = td.render_html(d)
    assert "output limited" in html_out and html_out.count("<tr") <= 4_001


# ---------------------------------------------------------------------------
# fingerprint_response and cluster_responses
# ---------------------------------------------------------------------------

def test_fingerprint_fields_for_html():
    fp = td.fingerprint_response(_resp(HTML_A))
    assert set(fp) == {"status", "kind", "content_type", "length", "length_bucket", "words",
                       "lines", "title", "structure", "structure_hash", "normalised_hash"}
    assert fp["status"] == 200 and fp["kind"] == "html" and fp["content_type"] == "text/html"
    assert fp["title"] == "Account - Alice"
    assert fp["length"] == len(HTML_A) and fp["length_bucket"] == "256-511"
    assert 256 <= len(HTML_A) <= 511
    assert fp["lines"] == 9 and fp["structure"] == "tags"
    assert re.fullmatch(r"[0-9a-f]{16}", fp["structure_hash"])
    json.dumps(fp)


def test_fingerprint_is_stable_across_volatile_values():
    one, two = td.fingerprint_response(_resp(HTML_A)), td.fingerprint_response(_resp(HTML_A2))
    assert one["structure_hash"] == two["structure_hash"]
    assert one["normalised_hash"] == two["normalised_hash"]
    changed = td.fingerprint_response(_resp(HTML_A.replace("100 EUR", "999 EUR")))
    assert changed["structure_hash"] == one["structure_hash"]
    assert changed["normalised_hash"] != one["normalised_hash"]


def test_fingerprint_structure_hash_follows_tag_skeleton():
    para = td.fingerprint_response(_resp("<html><body><div><p>text</p></div></body></html>"))
    other_text = td.fingerprint_response(_resp("<html><body><div><p>other</p></div></body></html>"))
    table = td.fingerprint_response(_resp("<html><body><table><tr><td>text</td></tr></table></body></html>"))
    assert para["structure_hash"] == other_text["structure_hash"]
    assert para["structure_hash"] != table["structure_hash"]


def test_fingerprint_json_key_skeleton():
    base = td.fingerprint_response(_resp('{"a": 1, "b": {"c": [1, 2]}}', headers={}))
    reordered = td.fingerprint_response(_resp('{"b": {"c": [9]}, "a": 7}', headers={}))
    extra = td.fingerprint_response(_resp('{"a": 1, "b": {"c": [1, 2], "d": 1}}', headers={}))
    assert base["kind"] == "json" and base["structure"] == "json-keys"
    assert base["structure_hash"] == reordered["structure_hash"]
    assert base["structure_hash"] != extra["structure_hash"]


def test_fingerprint_plain_text_empty_and_invalid_input():
    text = td.fingerprint_response({"status": 404, "body": "Not found\nline 2"})
    assert (text["kind"], text["words"], text["lines"], text["length_bucket"]) == ("text", 4, 2, "16-31")
    empty = td.fingerprint_response({})
    assert empty["length"] == 0 and empty["length_bucket"] == "0" and empty["status"] is None
    for bad in ("text", None, 5, ["a"]):
        with pytest.raises(td.TextDiffError):
            td.fingerprint_response(bad)
    with pytest.raises(td.TextDiffError):
        td.fingerprint_response({"body": 12})


def test_fingerprint_does_not_expose_body_secrets():
    fp = td.fingerprint_response(_resp(f"<html><head><title>T</title></head><body>token={SESSION_A}"
                                       f" {API_KEY}</body></html>"))
    assert SESSION_A not in json.dumps(fp) and API_KEY not in json.dumps(fp)


def _scan_results():
    page = ("<html><head><title>Item</title></head><body><h1>Item {}</h1><p>Some description "
            "text that is long enough to matter for the comparison of words here.</p></body></html>")
    denied = ("<html><body><h1>Access denied</h1><p>You are not allowed to view this resource. "
              "Contact the administrator.</p></body></html>")
    responses = [_resp(page.format(i)) for i in range(5)]
    responses += [_resp(denied, status=403)] * 3
    responses += [_resp(denied, status=200), _resp(page.format(99))]
    return responses


def test_cluster_groups_behavioural_classes():
    clusters = td.cluster_responses(_scan_results())
    assert clusters == [[0, 1, 2, 3, 4, 9], [5, 6, 7], [8]]
    # The baseline (index 0) leads the first class; the others differ from it.
    assert clusters[0][0] == 0


def test_cluster_threshold_changes_granularity():
    responses = _scan_results()
    strict = td.cluster_responses(responses, threshold=1.0)
    loose = td.cluster_responses(responses, threshold=0.0)
    assert len(strict) >= len(td.cluster_responses(responses)) >= len(loose)
    # Status still separates classes at the loosest threshold.
    assert [5, 6, 7] in loose
    for clusters in (strict, loose):
        flat = sorted(i for cluster in clusters for i in cluster)
        assert flat == list(range(len(responses)))
        assert all(cluster == sorted(cluster) for cluster in clusters)
        assert clusters == sorted(clusters, key=lambda cluster: cluster[0])


def test_cluster_ignores_volatile_values_and_is_deterministic():
    responses = [_resp(HTML_A), _resp(HTML_A2), _resp("<html><body><p>error</p></body></html>")]
    first = td.cluster_responses(responses)
    assert first == [[0, 1], [2]]
    assert td.cluster_responses(responses) == first
    assert td.cluster_responses([]) == []
    assert td.cluster_responses([{}]) == [[0]]


def test_cluster_cap_and_argument_validation():
    assert td.MAX_CLUSTER_RESPONSES == 2000
    with pytest.raises(td.TextDiffError):
        td.cluster_responses([{}] * (td.MAX_CLUSTER_RESPONSES + 1))
    for bad in (1.5, -0.1, "0.9", None, True):
        with pytest.raises(td.TextDiffError):
            td.cluster_responses([{}], threshold=bad)
    with pytest.raises(td.TextDiffError):
        td.cluster_responses([{}, "not a response"])
    with pytest.raises(td.TextDiffError):
        td.cluster_responses("abc")


def test_cluster_performance_guard_at_the_cap():
    responses = [_resp("<p>" + f"u{i} w{i} " * 300, headers={}) for i in range(td.MAX_CLUSTER_RESPONSES)]
    start = time.perf_counter()
    clusters = td.cluster_responses(responses)
    assert time.perf_counter() - start < 2.0
    assert sum(len(cluster) for cluster in clusters) == len(responses)


# ---------------------------------------------------------------------------
# Module hygiene
# ---------------------------------------------------------------------------

def test_public_names_exist_and_constants_are_consistent():
    for name in td.__all__:
        assert hasattr(td, name), name
    assert td.MODES == ("line", "word", "char")
    assert set(td.IGNORE_OPTIONS) == {"volatile", "whitespace", "case"}
    assert set(td.VERDICTS) == {"identical", "identical-ignoring-volatile", "minor-differences",
                                "different", "not-comparable"}
    assert td.MAX_TEXT_CHARS <= 2_000_000


def test_module_is_pure_standard_library_and_offline():
    with open(td.__file__, encoding="utf-8") as handle:
        source = handle.read()
    imported = set(re.findall(r"^(?:from|import)\s+([A-Za-z_][\w.]*)", source, re.MULTILINE))
    assert imported <= {"__future__", "difflib", "hashlib", "html", "json", "re", "zlib", "bisect",
                        "collections", "dataclasses", "html.parser", "itertools", "typing",
                        "raven.analyzers", "raven.analyzers.base", "raven.analyzers.json_diff"}
    for banned in ("socket", "subprocess", "urllib", "os.environ", "eval(", "exec(", "pickle",
                   "open("):
        assert banned not in source
