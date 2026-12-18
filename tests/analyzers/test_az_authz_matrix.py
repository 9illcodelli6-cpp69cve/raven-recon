"""Tests for raven.analyzers.authz_matrix (offline access-control matrix)."""
import json
import random
import time

import pytest

from raven.analyzers import authz_matrix as mod
from raven.analyzers.authz_matrix import (
    Candidate,
    MatrixResult,
    Observation,
    build_matrix,
    normalise_request_key,
    render_markdown,
    to_signals,
)
from raven.analyzers.base import Signal
from raven.scope import Scope

BASE = "https://app.example.com"
ORDER = BASE + "/api/orders/1001"
ORDER_BODY = {"id": 1001, "email": "alice@example.com", "total": 42, "items": [1, 2, 3]}

# Credential-shaped test values are always assembled from pieces.
BEARER = "Bearer " + "tok" + "A1b2C3d4E5f6G7h8"
COOKIE = "session=" + "c00k1e" + "Zz9Yy8Xx7Ww6"
JWT = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0",
                "s1gnatur3" + "s1gnatur3"])
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
QUERY_SECRET = "qs" + "Secret" + "9f8e7d6c5b4a"


def obs(identity, method="GET", url=ORDER, status=200, body=None, **extra):
    if body is None:
        body = ""
    elif not isinstance(body, (str, bytes)):
        body = json.dumps(body)
    item = {"identity": identity, "method": method, "url": url, "status": status, "body": body}
    item.update(extra)
    return item


def dump(result):
    """Everything the module can emit for a result, as one string."""
    signals = [s.to_dict() for s in to_signals(result)]
    return json.dumps(result.to_dict(), ensure_ascii=False) + render_markdown(result) + \
        json.dumps(signals, ensure_ascii=False)


def kinds(result):
    return [c.kind for c in result.candidates]


def owner_and_other(other_body=None, **extra):
    return [
        obs("userA", body=ORDER_BODY, owner="userA"),
        obs("userB", body=ORDER_BODY if other_body is None else other_body, owner="userA",
            **extra),
    ]


# ---------------------------------------------------------------------------
# Request keys
# ---------------------------------------------------------------------------

def test_key_drops_cache_busters():
    a = normalise_request_key("get", ORDER + "?_=1700000000&view=full")
    b = normalise_request_key("GET", ORDER + "?view=full&cb=42&nocache=1")
    assert a == b == "GET " + ORDER + "?view=full"


def test_key_is_query_order_insensitive_and_keeps_repeats_in_order():
    a = normalise_request_key("GET", BASE + "/s?b=2&a=1&a=3")
    b = normalise_request_key("GET", BASE + "/s?a=1&a=3&b=2")
    assert a == b
    assert a.endswith("?a=1&a=3&b=2")


def test_key_masks_credential_query_values():
    key = normalise_request_key("GET", BASE + "/api/me?access_token=" + QUERY_SECRET + "&x=1")
    assert QUERY_SECRET not in key
    assert "access_token=REDACTED" in key and "x=1" in key


def test_key_masks_jwt_query_value_under_plain_name():
    key = normalise_request_key("GET", BASE + "/cb?data=" + JWT)
    assert JWT not in key and "data=REDACTED" in key


def test_key_masks_token_shaped_path_segment():
    key = normalise_request_key("GET", BASE + "/reset/" + JWT + "/confirm")
    assert JWT not in key
    assert key.endswith("/confirm") and "redacted" in key


def test_key_canonicalises_host_port_and_fragment():
    a = normalise_request_key("GET", "HTTPS://App.Example.com:443/api/x#frag")
    assert a == "GET https://app.example.com/api/x"


@pytest.mark.parametrize("method,url", [
    ("GET", "ftp://example.com/x"),
    ("GET", "https://user:pw@example.com/x"),
    ("GET", "not a url"),
    ("G E T", ORDER),
    ("", ORDER),
])
def test_key_rejects_bad_method_or_url(method, url):
    with pytest.raises(ValueError):
        normalise_request_key(method, url)


def test_key_rejects_non_string_url():
    with pytest.raises(ValueError):
        normalise_request_key("GET", 5)


def test_very_long_url_key_is_bounded():
    url = BASE + "/p?" + "&".join(f"k{i}=v{i}" for i in range(700))
    assert len(url) < 8192
    assert len(normalise_request_key("GET", url)) < 600


# ---------------------------------------------------------------------------
# Grouping and labels
# ---------------------------------------------------------------------------

def test_groups_identities_into_one_row_in_stable_column_order():
    result = build_matrix([
        obs("anonymous", status=401, url=ORDER + "?_=3"),
        obs("userB", body=ORDER_BODY, url=ORDER + "?_=2"),
        obs("userA", body=ORDER_BODY, url=ORDER + "?_=1", owner="userA"),
    ])
    assert len(result.rows) == 1
    assert result.identities == ("userA", "userB", "anonymous")
    assert result.baseline == "userA" and result.baseline_source == "owner-field"
    assert [c.identity for c in result.rows[0].cells] == ["userA", "userB", "anonymous"]
    assert result.anonymous == ("anonymous",)


def test_same_label_for_json_with_different_key_order():
    reordered = {"total": 42, "items": [1, 2, 3], "email": "alice@example.com", "id": 1001}
    result = build_matrix(owner_and_other(reordered))
    cell = result.rows[0].cell("userB")
    assert cell.label == "same-as-baseline"
    assert cell.similarity == 1.0 and cell.similarity_method == "digest"
    assert cell.digest == result.rows[0].cell("userA").digest
    assert cell.compared_to == "userA"


def test_same_label_ignores_volatile_json_fields():
    a = dict(ORDER_BODY, timestamp="2026-01-01T10:00:00Z")
    b = dict(ORDER_BODY, timestamp="2026-01-01T10:00:05Z")
    result = build_matrix([obs("userA", body=a, owner="userA"), obs("userB", body=b)])
    cell = result.rows[0].cell("userB")
    assert cell.label == "same-as-baseline" and cell.similarity_method == "json"
    assert cell.digest != result.rows[0].cell("userA").digest


def test_similar_label_for_mostly_equal_json():
    base = {f"field{i}": i for i in range(30)}
    other = dict(base, field7="changed")
    result = build_matrix([obs("userA", body=base), obs("userB", body=other)], baseline="userA")
    cell = result.rows[0].cell("userB")
    assert cell.label == "similar-to-baseline"
    assert 0.9 <= cell.similarity < 1.0 and cell.similarity_method == "json"


def test_different_label_for_unrelated_json():
    other = {"id": 2002, "email": "bob@example.com", "total": 7, "items": [9]}
    result = build_matrix(owner_and_other(other))
    cell = result.rows[0].cell("userB")
    assert cell.label == "different" and cell.similarity < 0.9


def test_similar_threshold_changes_the_label():
    base = {f"field{i}": i for i in range(10)}
    other = dict(base, field1="x", field2="y")
    items = [obs("userA", body=base), obs("userB", body=other)]
    assert build_matrix(items, baseline="userA").rows[0].cell("userB").label == "different"
    relaxed = build_matrix(items, baseline="userA", similar_threshold=0.6)
    assert relaxed.rows[0].cell("userB").label == "similar-to-baseline"


def test_token_overlap_for_text_bodies():
    page = "<html><body>" + " ".join(f"word{i}" for i in range(200)) + "</body></html>"
    near = page.replace("word5 ", "other5 ")
    far = "<html><body>Access to this page is restricted</body></html>"
    result = build_matrix([
        obs("userA", body=page), obs("userB", body=near), obs("userC", body=far),
    ], baseline="userA")
    row = result.rows[0]
    assert row.cell("userB").label == "similar-to-baseline"
    assert row.cell("userB").similarity_method == "tokens"
    assert row.cell("userC").label == "different"
    assert row.cell("userA").body_kind == "text"


def test_xssi_prefixed_json_is_compared_as_json():
    body = ")]}',\n" + json.dumps(ORDER_BODY)
    result = build_matrix([obs("userA", body=body), obs("userB", body=ORDER_BODY)],
                          baseline="userA")
    assert result.rows[0].cell("userA").body_kind == "json"
    assert result.rows[0].cell("userB").label == "same-as-baseline"


@pytest.mark.parametrize("status", [401, 403, 404])
def test_denied_label(status):
    result = build_matrix([obs("userA", body=ORDER_BODY),
                           obs("userB", status=status, body='{"error":"no"}')], baseline="userA")
    assert result.rows[0].cell("userB").label == "denied"


def test_redirect_labels():
    result = build_matrix([
        obs("userA", body=ORDER_BODY),
        obs("userB", status=302, headers={"Location": "/account/login?next=%2Fapi"}),
        obs("userC", status=301, headers=[{"name": "location", "value": "/api/v2/orders/1001"}]),
    ], baseline="userA")
    row = result.rows[0]
    assert row.cell("userB").label == "redirect-to-login"
    assert row.cell("userC").label == "redirect"


def test_error_and_missing_status_labels():
    result = build_matrix([
        obs("userA", body=ORDER_BODY),
        obs("userB", status=500, body="boom"),
        obs("userC", status=None, body=""),
        obs("userD", status="429", body="slow down"),
    ], baseline="userA")
    row = result.rows[0]
    assert [row.cell(n).label for n in ("userB", "userC", "userD")] == ["error"] * 3
    assert row.cell("userD").status == 429


def test_empty_and_not_captured_labels():
    result = build_matrix([
        obs("userA", body=ORDER_BODY),
        obs("userB", status=200, body="  \n "),
        obs("userC", url=BASE + "/api/other", body="x"),
    ], baseline="userA")
    row = result.row("GET " + ORDER)
    assert row.cell("userB").label == "empty"
    assert row.cell("userC").label == "not-captured"
    assert row.cell("userC").status is None and row.cell("userC").captures == 0


def test_no_baseline_label_when_reference_was_denied():
    result = build_matrix([obs("userA", status=403, body="no"), obs("userB", body=ORDER_BODY)],
                          baseline="userA")
    row = result.rows[0]
    assert row.cell("userA").label == "denied"
    assert row.cell("userB").label == "no-baseline"
    assert row.cell("userB").similarity is None


def test_content_type_is_a_bare_media_type():
    result = build_matrix([obs("userA", body=ORDER_BODY, headers={
        "content-type": "Application/JSON; charset=utf-8", "X-Other": "v"})])
    assert result.rows[0].cell("userA").content_type == "application/json"
    weird = build_matrix([obs("userA", body="x", headers={"Content-Type": "<script>|x"})])
    assert weird.rows[0].cell("userA").content_type == ""


def test_last_capture_wins_and_counts_captures():
    result = build_matrix([
        obs("userA", body=ORDER_BODY),
        obs("userB", status=403, body="no"),
        obs("userB", status=200, body=ORDER_BODY),
    ], baseline="userA")
    cell = result.rows[0].cell("userB")
    assert cell.label == "same-as-baseline" and cell.captures == 2


def test_bytes_body_is_accepted():
    raw = json.dumps(ORDER_BODY).encode()
    result = build_matrix([obs("userA", body=raw), obs("userB", body=ORDER_BODY)],
                          baseline="userA")
    assert result.rows[0].cell("userB").label == "same-as-baseline"
    assert result.rows[0].cell("userA").body_length == len(raw)


def test_observation_dataclass_input():
    result = build_matrix([
        Observation("userA", "GET", ORDER, 200, json.dumps(ORDER_BODY), owner="userA"),
        Observation("userB", "get", ORDER, 200, json.dumps(ORDER_BODY)),
    ])
    assert result.rows[0].cell("userB").label == "same-as-baseline"


# ---------------------------------------------------------------------------
# Baseline choice
# ---------------------------------------------------------------------------

def test_given_baseline_wins_and_is_listed_first():
    result = build_matrix(owner_and_other(), baseline="userB")
    assert result.baseline == "userB" and result.baseline_source == "given"
    assert result.identities[0] == "userB"
    # The declared owner is still the row's reference when it was captured.
    assert result.rows[0].reference == "userA"


def test_baseline_from_role_then_most_2xx_then_none():
    by_role = build_matrix([
        obs("zed", body="a b c", role="admin"), obs("amy", body="a b c", role="viewer"),
    ])
    assert (by_role.baseline, by_role.baseline_source) == ("zed", "role")
    by_count = build_matrix([
        obs("amy", status=403), obs("zed", body="x"), obs("zed", url=BASE + "/b", body="y"),
    ])
    assert (by_count.baseline, by_count.baseline_source) == ("zed", "most-2xx")
    none = build_matrix([obs("anonymous", body="x")])
    assert (none.baseline, none.baseline_source) == ("", "none")
    assert any("No authenticated identity" in note for note in none.notes)


def test_missing_given_baseline_becomes_a_gap():
    result = build_matrix([obs("userB", body=ORDER_BODY)], baseline="userA")
    assert result.identities == ("userA", "userB")
    assert result.rows[0].cell("userA").label == "not-captured"
    assert result.rows[0].cell("userB").label == "no-baseline"
    assert "identity-without-captures" in [g.kind for g in result.gaps]


# ---------------------------------------------------------------------------
# Review candidates
# ---------------------------------------------------------------------------

def test_cross_identity_match_for_declared_non_owner():
    result = build_matrix(owner_and_other())
    assert kinds(result) == ["cross-identity-match"]
    cand = result.candidates[0]
    assert isinstance(cand, Candidate)
    assert cand.priority == "high" and cand.identity == "userB"
    assert "not the declared owner" in cand.reason and "object identifier" in cand.reason
    assert "by hand" in cand.verify
    assert [c["identity"] for c in cand.cells] == ["userA", "userB"]
    assert result.rows[0].personal_fields == ("email",)
    assert result.rows[0].has_object_id is True


def test_no_candidate_without_object_id_or_personal_fields():
    url = BASE + "/api/products"
    body = {"products": ["chair", "table"], "count": 2}
    result = build_matrix([obs("userA", url=url, body=body), obs("userB", url=url, body=body)],
                          baseline="userA")
    assert result.rows[0].cell("userB").label == "same-as-baseline"
    assert result.candidates == ()


def test_personal_fields_alone_make_a_candidate():
    url = BASE + "/api/profile"
    body = {"first_name": "Alice", "phone": "+100000000", "plan": "pro"}
    result = build_matrix([obs("userA", url=url, body=body), obs("userB", url=url, body=body)],
                          baseline="userA")
    assert result.rows[0].personal_fields == ("name", "phone")
    assert kinds(result) == ["cross-identity-match"]
    assert result.candidates[0].priority == "medium"


def test_lower_privilege_role_is_a_candidate_and_higher_is_not():
    lower = build_matrix([
        obs("boss", body=ORDER_BODY, role="admin"), obs("temp", body=ORDER_BODY, role="viewer"),
    ], baseline="boss")
    assert kinds(lower) == ["cross-identity-match"]
    assert "lower-privilege" in lower.candidates[0].reason
    higher = build_matrix([
        obs("temp", body=ORDER_BODY, role="viewer"), obs("boss", body=ORDER_BODY, role="admin"),
    ], baseline="temp")
    assert higher.candidates == ()


def test_owner_is_never_a_candidate_on_their_own_object():
    # Baseline userA reads userB's object: userA is the non-owner here, userB is not flagged.
    result = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userB"),
        obs("userB", body=ORDER_BODY, owner="userB"),
    ], baseline="userA")
    assert result.rows[0].reference == "userB"
    assert [(c.kind, c.identity) for c in result.candidates] == [
        ("cross-identity-match", "userA")]


def test_similar_match_scores_below_same_match():
    near = dict(ORDER_BODY, note="x", a=1, b=2, c=3, d=4, e=5, f=6, g=7, h=8)
    base = dict(near, note="y")
    same = build_matrix([obs("userA", body=base, owner="userA"), obs("userB", body=base)])
    similar = build_matrix([obs("userA", body=base, owner="userA"), obs("userB", body=near)])
    assert similar.rows[0].cell("userB").label == "similar-to-baseline"
    assert similar.candidates[0].score < same.candidates[0].score
    assert similar.candidates[0].confidence < same.candidates[0].confidence


def test_anonymous_match_against_reference():
    result = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userA"), obs("guest", body=ORDER_BODY),
    ])
    assert kinds(result) == ["anonymous-match"]
    cand = result.candidates[0]
    assert cand.priority == "high" and "meant to be public" in cand.verify
    assert cand.cells[0]["identity"] == "userA"


def test_anonymous_match_against_another_authenticated_identity():
    other = {"id": 7, "email": "bob@example.com", "list": [5, 6]}
    result = build_matrix([
        obs("userA", body=ORDER_BODY), obs("userB", body=other),
        obs("visitor", body=other, role="anonymous"),
    ], baseline="userA")
    assert result.rows[0].cell("visitor").label == "different"
    anon = [c for c in result.candidates if c.kind == "anonymous-match"]
    assert len(anon) == 1 and anon[0].cells[0]["identity"] == "userB"


def test_anonymous_public_page_is_low_priority_and_denied_is_none():
    url = BASE + "/about"
    public = build_matrix([obs("userA", url=url, body="About us page text"),
                           obs("anon", url=url, body="About us page text")])
    assert [(c.kind, c.priority) for c in public.candidates] == [("anonymous-match", "low")]
    denied = build_matrix([obs("userA", body=ORDER_BODY), obs("anon", status=401)])
    assert denied.candidates == ()


def test_explicit_anonymous_name():
    result = build_matrix([obs("userA", body=ORDER_BODY), obs("probe", body=ORDER_BODY)],
                          baseline="userA", anonymous=["probe"])
    assert result.anonymous == ("probe",)
    assert kinds(result) == ["anonymous-match"]


def test_state_change_accepted_for_non_owner():
    result = build_matrix([
        obs("userA", method="DELETE", status=204, owner="userA"),
        obs("userB", method="DELETE", status=204, owner="userA"),
    ])
    assert [(c.kind, c.identity, c.priority) for c in result.candidates] == [
        ("state-change-accepted", "userB", "high")]
    assert "2xx status alone does not show" in result.candidates[0].verify


def test_state_change_denied_or_by_owner_is_not_a_candidate():
    result = build_matrix([
        obs("userA", method="PUT", status=200, body="{}", owner="userA"),
        obs("userB", method="PUT", status=403, body="no", owner="userA"),
    ])
    assert result.candidates == ()


def test_state_change_by_anonymous_ranks_above_other_identity_on_collection():
    url = BASE + "/api/orders"
    result = build_matrix([
        obs("userA", method="POST", url=url, status=201, body='{"ok":true}'),
        obs("userB", method="POST", url=url, status=201, body='{"ok":true}'),
        obs("anonymous", method="POST", url=url, status=201, body='{"ok":true}'),
    ], baseline="userA")
    changes = [c for c in result.candidates if c.kind == "state-change-accepted"]
    assert [(c.identity, c.priority) for c in changes] == [
        ("anonymous", "medium"), ("userB", "low")]


def test_inconsistent_denial_across_sibling_methods():
    result = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userA"),
        obs("userB", status=403, body="no", owner="userA"),
        obs("userB", method="PATCH", status=200, body='{"ok":true}', owner="userA"),
    ])
    found = [c for c in result.candidates if c.kind == "inconsistent-denial"]
    assert len(found) == 1
    cand = found[0]
    assert cand.identity == "userB" and cand.priority == "high"
    assert "denied for GET" in cand.reason and "PATCH" in cand.reason
    assert {c["label"] for c in cand.cells} >= {"denied"}


def test_inconsistent_denial_ignores_options_and_same_method():
    result = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userA"),
        obs("userB", status=403, body="no", owner="userA"),
        obs("userB", method="OPTIONS", status=204, owner="userA"),
        obs("userB", url=ORDER + "?view=full", status=200, body="x", owner="userA"),
    ])
    assert "inconsistent-denial" not in kinds(result)


def test_candidates_are_ranked_by_score():
    result = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userA"),
        obs("userB", body=ORDER_BODY, owner="userA"),
        obs("userA", url=BASE + "/about", body="About us"),
        obs("anon", url=BASE + "/about", body="About us"),
        obs("userB", method="POST", url=BASE + "/api/notes", status=201, body="{}"),
    ])
    scores = [c.score for c in result.candidates]
    assert len(scores) == 3 and scores == sorted(scores, reverse=True)
    assert result.candidates[0].kind == "cross-identity-match"
    assert all(c.priority in ("high", "medium", "low") for c in result.candidates)


# ---------------------------------------------------------------------------
# Coverage gaps
# ---------------------------------------------------------------------------

def test_single_identity_key_gap_and_missing_keys():
    result = build_matrix([
        obs("userA", body=ORDER_BODY), obs("userB", body=ORDER_BODY),
        obs("userA", url=BASE + "/api/invoices/7", body="{}"),
    ], baseline="userA")
    by_kind = {g.kind: g for g in result.gaps}
    assert by_kind["single-identity-key"].key == "GET " + BASE + "/api/invoices/7"
    assert by_kind["single-identity-key"].identity == "userA"
    missing = by_kind["identity-missing-keys"]
    assert missing.identity == "userB" and missing.count == 1
    assert missing.examples == ("GET " + BASE + "/api/invoices/7",)
    coverage = result.to_dict()["coverage"]
    assert coverage == {
        "keys": 2, "identities": 2, "cells": 4, "cells_captured": 3,
        "cells_not_captured": 1, "single_identity_keys": 1, "identities_without_captures": 0,
    }


def test_declared_identity_without_captures_is_a_gap():
    result = build_matrix(owner_and_other(), identities=["userA", "userB", "lowpriv", "anon"])
    assert result.identities == ("userA", "lowpriv", "userB", "anon")
    gaps = [(g.kind, g.identity) for g in result.gaps]
    assert ("identity-without-captures", "lowpriv") in gaps
    assert ("identity-without-captures", "anon") in gaps
    assert result.rows[0].cell("lowpriv").label == "not-captured"


def test_owner_not_captured_gap_and_owner_conflict_note():
    result = build_matrix([obs("userB", body=ORDER_BODY, owner="userA")])
    assert ("owner-not-captured", "userA") in [(g.kind, g.identity) for g in result.gaps]
    conflict = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userA"), obs("userB", body=ORDER_BODY, owner="userB"),
    ])
    assert conflict.rows[0].owner == ""
    assert any("more than one owner" in note for note in conflict.notes)


# ---------------------------------------------------------------------------
# Redaction and wording
# ---------------------------------------------------------------------------

def test_credential_headers_never_appear_in_any_output():
    headers = {"Authorization": BEARER, "Cookie": COOKIE, "X-Api-Key": AWS_ID,
               "X-Custom-Session": JWT, "Content-Type": "application/json"}
    result = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userA", headers=headers),
        obs("userB", body=ORDER_BODY, headers=headers),
    ], include_excerpts=True)
    text = dump(result)
    for secret in (BEARER, BEARER.split(" ")[1], COOKIE, COOKIE.split("=")[1], AWS_ID, JWT):
        assert secret not in text
    assert "Authorization" not in text and "Cookie" not in text


def test_observation_to_dict_drops_credential_headers_and_body():
    item = Observation("userA", "GET", ORDER + "?token=" + QUERY_SECRET, 200,
                       "body-" + QUERY_SECRET,
                       headers={"Authorization": BEARER, "Cookie": COOKIE, "Accept": JWT})
    out = item.to_dict()
    text = json.dumps(out)
    assert out["header_names"] == ["Accept"]
    assert out["body_length"] == len("body-" + QUERY_SECRET)
    for secret in (BEARER, COOKIE, JWT, QUERY_SECRET):
        assert secret not in text
    assert Observation("u", "GET", "nonsense").to_dict()["url"] == "[url not accepted]"


def test_query_and_path_secrets_never_appear_in_output():
    url = BASE + "/api/files/" + JWT + "?api_key=" + QUERY_SECRET + "&sig=" + AWS_ID
    result = build_matrix([obs("userA", url=url, body="{}"), obs("userB", url=url, status=403)])
    text = dump(result)
    assert len(result.rows) == 1
    for secret in (JWT, QUERY_SECRET, AWS_ID):
        assert secret not in text


def test_body_text_is_absent_by_default():
    marker = "UNIQUE-BODY-MARKER-0001"
    result = build_matrix([obs("userA", body={"note": marker}), obs("userB", body=marker)])
    assert marker not in dump(result)
    assert all(cell.excerpt == "" for row in result.rows for cell in row.cells)


def test_excerpt_is_clipped_and_redacted_when_enabled():
    password = "my pass " + "w0rd!" + "Zx9"
    body = json.dumps({
        "password": password, "token": JWT, "aws": AWS_ID, "auth": BEARER,
        "email": "alice@example.com", "filler": "f" * 500,
    })
    result = build_matrix([obs("userA", body=body)], include_excerpts=True)
    excerpt = result.rows[0].cell("userA").excerpt
    assert 0 < len(excerpt) <= mod.EXCERPT_CHARS
    for secret in (password, "w0rd!", JWT, AWS_ID, BEARER.split(" ")[1], "alice@example.com"):
        assert secret not in excerpt
    assert "redacted" in excerpt


def test_excerpt_redacts_echoed_cookie_header_and_generic_token():
    generic = "Zq9" + "x" * 10 + "7Kp" + "m" * 10 + "42Lw" + "n" * 6
    body = "Set-Cookie: " + COOKIE + "; Path=/\nid " + generic
    result = build_matrix([obs("userA", body=body)], include_excerpts=True)
    excerpt = result.rows[0].cell("userA").excerpt
    assert COOKIE not in excerpt and COOKIE.split("=")[1] not in excerpt
    assert generic not in excerpt


def test_output_wording_is_neutral():
    result = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userA"), obs("userB", body=ORDER_BODY),
        obs("anon", body=ORDER_BODY),
        obs("userB", method="DELETE", status=204, owner="userA"),
    ])
    assert len(result.candidates) >= 3
    text = dump(result).lower()
    for word in ("vulnerab", "exploit", "confirmed", "bypass", "payload"):
        assert word not in text


def test_notes_and_limits_state_what_the_measurement_cannot_show():
    result = build_matrix([])
    assert mod.STATEMENT in result.notes and mod.STATEMENT in result.limits
    assert "never prove" in mod.STATEMENT
    out = result.to_dict()
    assert out["measured"] and out["notes"] and out["limits"]
    assert out["rows"] == [] and out["candidates"] == [] and out["truncated"] is False


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------

def test_scope_labels_rows_and_keeps_out_of_scope_rows_out_of_candidates():
    scope = Scope(include=["app.example.com"], exclude=[], ports=[443])
    other = "https://other.example.net/api/orders/1001"
    result = build_matrix(owner_and_other() + [
        obs("userA", url=other, body=ORDER_BODY, owner="userA"),
        obs("userB", url=other, body=ORDER_BODY, owner="userA"),
    ], scope=scope)
    assert {row.url: row.in_scope for row in result.rows} == {ORDER: True, other: False}
    assert [c.key for c in result.candidates] == ["GET " + ORDER]
    assert any("outside the given scope" in note for note in result.notes)
    assert "(out of scope)" in render_markdown(result)
    assert (scope.include, scope.exclude, scope.ports) == (["app.example.com"], [], [443])


def test_scope_mapping_is_accepted_and_not_modified():
    raw = {"include": ["*.example.com"], "exclude": ["app.example.com"]}
    result = build_matrix(owner_and_other(), scope=raw)
    assert result.rows[0].in_scope is False and result.candidates == ()
    assert raw == {"include": ["*.example.com"], "exclude": ["app.example.com"]}
    assert build_matrix(owner_and_other()).rows[0].in_scope is None


@pytest.mark.parametrize("scope", ["app.example.com", 5, {"include": "x"}, {"include": []},
                                   {"include": [1]}])
def test_bad_scope_raises_value_error(scope):
    with pytest.raises(ValueError):
        build_matrix(owner_and_other(), scope=scope)


# ---------------------------------------------------------------------------
# Malformed and hostile input
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [None, "text", {"identity": "a"}, 5, b"bytes"])
def test_observations_must_be_a_list(value):
    with pytest.raises(ValueError, match="observations must be a list"):
        build_matrix(value)


@pytest.mark.parametrize("patch", [
    {"identity": ""}, {"identity": None}, {"identity": "x" * 65}, {"identity": "a\nb"},
    {"method": 5}, {"method": "GET /x"}, {"url": ""}, {"url": None}, {"url": 12},
    {"status": True}, {"status": 99}, {"status": 600}, {"status": "ok"}, {"status": 200.5},
    {"body": {"a": 1}}, {"body": 5}, {"headers": "Cookie: x"}, {"owner": 7}, {"role": ["a"]},
])
def test_bad_observation_fields_raise_value_error(patch):
    item = obs("userA", body="x")
    item.update(patch)
    with pytest.raises(ValueError, match="observation 1: "):
        build_matrix([obs("userA", body="x"), item])


def test_non_mapping_observation_raises_value_error():
    with pytest.raises(ValueError, match="observation 0"):
        build_matrix(["GET /x"])


@pytest.mark.parametrize("kwargs", [
    {"similar_threshold": 0.1}, {"similar_threshold": "high"}, {"similar_threshold": True},
    {"baseline": 5}, {"baseline": "x" * 100}, {"identities": "a\tb"}, {"identities": 5},
    {"anonymous": [5]}, {"identities": ["n%d" % i for i in range(100)]},
])
def test_bad_options_raise_value_error(kwargs):
    with pytest.raises(ValueError):
        build_matrix(owner_and_other(), **kwargs)


def test_unaccepted_urls_are_skipped_counted_and_not_echoed():
    bad = "https://user:" + QUERY_SECRET + "@app.example.com/x"
    result = build_matrix([
        obs("userA", body=ORDER_BODY), obs("userB", url=bad, body="x"),
        obs("userB", url="javascript:alert(1)", body="x"), obs("userB", url="/relative"),
    ], baseline="userA")
    assert dict(result.skipped) == {"url-not-accepted": 3}
    assert len(result.rows) == 1
    text = dump(result)
    assert QUERY_SECRET not in text and "javascript:" not in text


def test_hostile_bodies_do_not_crash():
    hostile = [
        "[" * 50_000, "{" + '"a":' * 20_000, "\x00\x01\x02" * 1000, "\ud800 lone surrogate",
        json.dumps({"a": {"b": {"c": [1, {"email": "x@y.zz"}]}}}), "@" * 5000, "a@" * 5000,
        "<!DOCTYPE x [<!ENTITY a 'b'>]><x>&a;</x>", "NaN", "1e999", "9" * 5000,
    ]
    items = []
    for index, body in enumerate(hostile):
        url = f"{BASE}/h/{index}"
        items += [obs("userA", url=url, body=body), obs("userB", url=url, body=body + " x")]
    result = build_matrix(items, baseline="userA", include_excerpts=True)
    assert len(result.rows) == len(hostile)
    json.dumps(result.to_dict())
    assert all(cell.label in mod.LABELS for row in result.rows for cell in row.cells)


def test_hostile_identity_and_url_text_is_escaped_in_markdown():
    name = "u|<b>`x`[l](h)"
    result = build_matrix([obs(name, url=BASE + "/a|b?x=<i>", body="x")])
    table = render_markdown(result)
    lines = table.splitlines()
    assert lines[0].count(" | ") == 1
    assert "<b>" not in table and "`" not in table and "[l]" not in table
    assert all(line.count("|") - line.count("\\|") == 3 for line in lines[:3])


def test_huge_header_list_and_odd_header_shapes_are_bounded():
    headers = [["X-%d" % i, "v"] for i in range(50_000)] + [["Content-Type", "text/html"]]
    result = build_matrix([
        obs("userA", body="x", headers=headers),
        obs("userB", body="x", headers=[5, None, ["only-one"], {"name": 1, "value": 2},
                                        {"name": "Content-Type", "value": "text/plain"}]),
    ], baseline="userA")
    assert result.rows[0].cell("userA").content_type == ""
    assert result.rows[0].cell("userB").content_type == "text/plain"


# ---------------------------------------------------------------------------
# Caps
# ---------------------------------------------------------------------------

def test_observation_cap_sets_truncated():
    items = [obs("userA", url=f"{BASE}/p/{i % 50}", body="x") for i in range(5_003)]
    items.append(obs("late", url=BASE + "/late", body="x"))
    result = build_matrix(items)
    assert result.truncated and "observations" in result.truncations
    assert "late" not in result.identities
    assert len(result.rows) == 50
    assert result.rows[0].cell("userA").captures <= 101
    assert any("first 5,000 observations" in note for note in result.notes)


def test_identity_cap_keeps_first_twelve():
    items = [obs(f"user{i:02d}", body="x") for i in range(15)]
    result = build_matrix(items)
    assert len(result.identities) == mod.MAX_IDENTITIES == 12
    assert "user14" not in result.identities
    assert "identities" in result.truncations
    assert dict(result.skipped)["identity-over-cap"] == 3


def test_key_cap_keeps_first_two_thousand():
    items = [obs("userA", url=f"{BASE}/k/{i}", body="") for i in range(2_010)]
    result = build_matrix(items)
    assert len(result.rows) == mod.MAX_KEYS == 2_000
    assert "keys" in result.truncations and dict(result.skipped)["key-over-cap"] == 10
    assert "gaps" in result.truncations and len(result.gaps) == mod.MAX_GAPS


def test_body_is_compared_up_to_the_cap_only():
    head = "word " * 40_000                       # exactly 200,000 characters
    assert len(head) == mod.MAX_BODY_CHARS
    result = build_matrix([
        obs("userA", body=head + "TAIL-ONE " * 1000),
        obs("userB", body=head + "TAIL-TWO " * 2000),
    ], baseline="userA")
    a, b = result.rows[0].cell("userA"), result.rows[0].cell("userB")
    assert a.body_clipped and b.body_clipped
    assert a.body_length == mod.MAX_BODY_CHARS + 9_000
    assert b.label == "same-as-baseline" and a.digest == b.digest


def test_total_body_budget_marks_cells_not_compared(monkeypatch):
    monkeypatch.setattr(mod, "MAX_TOTAL_BODY_CHARS", 30)
    result = build_matrix([
        obs("userA", url=BASE + "/a", body="a" * 20), obs("userB", url=BASE + "/a", body="b" * 20),
        obs("userA", url=BASE + "/b", body="c" * 20), obs("userB", url=BASE + "/b", body="c" * 20),
    ], baseline="userA")
    labels = [cell.label for row in result.rows for cell in row.cells]
    assert "not-compared" in labels
    assert "body-budget" in result.truncations and result.truncated
    assert result.candidates == ()


def test_candidate_cap(monkeypatch):
    monkeypatch.setattr(mod, "MAX_CANDIDATES", 5)
    items = []
    for i in range(20):
        url = f"{BASE}/api/orders/{1000 + i}"
        items += [obs("userA", url=url, body=ORDER_BODY, owner="userA"),
                  obs("userB", url=url, body=ORDER_BODY, owner="userA")]
    result = build_matrix(items)
    assert len(result.candidates) == 5 and "candidates" in result.truncations


# ---------------------------------------------------------------------------
# Rendering, signals, determinism, performance
# ---------------------------------------------------------------------------

def test_markdown_table_shape_and_row_bound():
    items = []
    for i in range(8):
        url = f"{BASE}/api/items/{i}"
        items += [obs("userA", url=url, body={"n": i}), obs("userB", url=url, status=403)]
    result = build_matrix(items, baseline="userA")
    table = result.to_markdown(max_rows=3)
    lines = table.splitlines()
    assert lines[0] == "| request | userA (baseline) | userB |"
    assert lines[1] == "| --- | --- | --- |"
    assert sum(1 for line in lines if line.startswith("| GET ")) == 3
    assert "5 more request key(s) not shown." in table
    assert "200 baseline" in table and "403 denied" in table
    assert mod.STATEMENT in table
    assert render_markdown(items).splitlines()[1] == "| --- | --- | --- |"
    assert "No request keys captured." in render_markdown([])


@pytest.mark.parametrize("bad", [0.5, "3", True, None])
def test_markdown_and_signal_limits_are_validated(bad):
    result = build_matrix(owner_and_other())
    with pytest.raises(ValueError):
        render_markdown(result, max_rows=bad)
    with pytest.raises(ValueError):
        to_signals(result, max_signals=bad)
    with pytest.raises(ValueError):
        to_signals("not a result")


def test_signals_are_bounded_sorted_and_factual():
    result = build_matrix([
        obs("userA", body=ORDER_BODY, owner="userA"), obs("userB", body=ORDER_BODY),
        obs("anon", body=ORDER_BODY), obs("userA", url=BASE + "/solo", body="x"),
    ])
    signals = to_signals(result)
    assert all(isinstance(s, Signal) and s.analyzer == "authz_matrix" for s in signals)
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)
    assert {s.kind for s in signals} == {
        "authz_matrix.cross-identity-match", "authz_matrix.anonymous-match",
        "authz_matrix.coverage-gaps"}
    assert all(s.title.startswith(("Review candidate", "Coverage gaps observed"))
               for s in signals)
    top = signals[0]
    assert top.detail["verify"] and top.detail["note"] == mod.STATEMENT
    assert "userB 200 same-as-baseline" in top.evidence or "anon 200" in top.evidence
    assert len(to_signals(result, max_signals=1)) == 1
    assert len(to_signals(result, max_signals=10_000)) == len(signals)


def test_signals_from_raw_observations_and_truncation_signal():
    assert to_signals([]) == []
    items = [obs(f"user{i:02d}", body="x") for i in range(14)]
    signal_kinds = [s.kind for s in to_signals(items)]
    assert "authz_matrix.truncated" in signal_kinds


def test_output_is_deterministic_and_json_serialisable():
    items = owner_and_other() + [
        obs("anon", status=302, headers={"Location": "/login"}),
        obs("userB", method="DELETE", status=204, owner="userA"),
        obs("userA", url=BASE + "/api/me", body={"email": "a@example.com"}),
    ]
    first = build_matrix(items, include_excerpts=True)
    second = build_matrix(items, include_excerpts=True)
    assert first == second
    assert json.dumps(first.to_dict(), sort_keys=True) == json.dumps(second.to_dict(),
                                                                     sort_keys=True)
    assert render_markdown(first) == render_markdown(second)
    assert [s.to_dict() for s in to_signals(first)] == [s.to_dict() for s in to_signals(second)]
    assert isinstance(first, MatrixResult)


def test_output_does_not_depend_on_input_order_without_duplicates():
    items = owner_and_other() + [
        obs("anon", status=401),
        obs("userC", body={"id": 5}, role="viewer"),
        obs("userA", url=BASE + "/api/me", body={"email": "a@example.com"}, owner="userA"),
        obs("userB", url=BASE + "/api/me", body={"email": "b@example.com"}, owner="userA"),
        obs("userB", method="PUT", status=200, body="{}", owner="userA"),
    ]
    expected = build_matrix(items).to_dict()
    rng = random.Random(7)
    for _ in range(5):
        shuffled = list(items)
        rng.shuffle(shuffled)
        assert build_matrix(shuffled).to_dict() == expected


def test_input_is_not_modified():
    items = owner_and_other(headers={"Cookie": COOKIE})
    snapshot = json.dumps(items, sort_keys=True)
    build_matrix(items, include_excerpts=True)
    assert json.dumps(items, sort_keys=True) == snapshot


def test_performance_guard_large_hostile_bodies():
    hostile = ("[" * 1000 + "a@" * 2000 + '{"k":' * 500 + "=" * 3000 + " ") * 150   # ~1 MB
    assert len(hostile) >= 1_000_000
    items = [obs(name, url=f"{BASE}/big/{i}", body=hostile + name)
             for i in range(3) for name in ("userA", "userB", "anon")]
    start = time.perf_counter()
    result = build_matrix(items, baseline="userA", include_excerpts=True)
    to_signals(result)
    render_markdown(result)
    assert time.perf_counter() - start < 2.0
    assert all(cell.body_clipped for row in result.rows for cell in row.cells)


def test_performance_guard_many_observations():
    body = json.dumps({"id": 1, "email": "a@example.com", "items": list(range(40))})
    items = [obs(name, url=f"{BASE}/api/orders/{i}?_={i}", body=body, owner="userA")
             for i in range(1_250) for name in ("userA", "userB", "userC", "anon")]
    assert len(items) == 5_000
    start = time.perf_counter()
    result = build_matrix(items)
    signals = to_signals(result)
    assert time.perf_counter() - start < 2.0
    assert len(result.rows) == 1_250 and not result.truncations[:1] == ("observations",)
    assert len(result.candidates) == mod.MAX_CANDIDATES
    assert len(signals) == 50


def test_public_api_is_exported():
    for name in mod.__all__:
        assert hasattr(mod, name)
    assert set(mod.CANDIDATE_KINDS) == {
        "cross-identity-match", "anonymous-match", "state-change-accepted",
        "inconsistent-denial"}
