"""Tests for the target-specific word-list builder.

The module turns already-captured content into small discovery word lists. It must
never emit credential material, must be deterministic, bounded and crash-free on
hostile input, and must work with or without PyYAML. Fake credentials below are
built from pieces so no contiguous credential-like literal exists in this file.
"""
import time

import pytest

from raven.analyzers import wordlist_builder as wb
from raven.analyzers.wordlist_builder import (
    BackupCandidate,
    Options,
    RankedWord,
    WordBank,
    WordSource,
    WordStat,
    api_resource_wordlist,
    backup_name_candidates,
    collect_words,
    extension_list,
    merge,
    param_wordlist,
    path_wordlist,
    rank,
    stats,
    subdomain_wordlist,
    to_text,
    variants,
)

# Fake secrets assembled from fragments (never a single credential literal).
STRIPE = "sk_" "live_" + "a" * 24
AWS = "AK" + "IA" + "1234567890ABCDEF"
GITHUB = "gh" "p_" + "b" * 36
JWT = "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20
RANDOM_ID = "9aB3xZ7QmN2pL5vT8wR1yK4cQ0dE"
HEXHASH = "deadbeefdeadbeef0123456789abcdef"


def _src(kind, text, url=""):
    return WordSource(kind, text, url)


# ── collection basics ─────────────────────────────────────────────────────────
def test_empty_sources_give_empty_bank():
    bank = collect_words([])
    assert isinstance(bank, WordBank)
    assert bank.entries == {}
    assert bank.n_sources == 0


def test_none_sources_give_empty_bank():
    assert collect_words(None).entries == {}


def test_single_wordsource_not_wrapped_in_list():
    bank = collect_words(_src("url", "https://x.example.com/account/profile"))
    assert bank.n_sources == 1
    assert "account" in bank.entries and "profile" in bank.entries


def test_url_path_words_collected():
    bank = collect_words(_src("url", "https://example.com/api/billing/invoices"))
    words = set(bank.entries)
    assert {"api", "billing", "invoices"} <= words


def test_url_identifiers_and_hashes_dropped_from_path():
    bank = collect_words(_src("url", "https://example.com/users/42/" + HEXHASH + "/orders"))
    assert "users" in bank.entries and "orders" in bank.entries
    assert "42" not in bank.entries
    assert HEXHASH not in bank.entries


def test_query_parameter_names_collected():
    bank = collect_words(_src("url", "https://example.com/s?sortBy=date&pageSize=10"))
    assert "sortBy" in bank.entries or "sort" in bank.entries
    assert "sort" in bank.entries and "by" in bank.entries
    assert "page" in bank.entries and "size" in bank.entries


def test_subdomain_labels_only_drop_domain_and_tld():
    bank = collect_words(_src("url", "https://api.staging.shop.example.com/x"))
    subs = subdomain_wordlist(bank)
    assert "api" in subs and "staging" in subs and "shop" in subs
    assert "example" not in subs and "com" not in subs


def test_file_name_and_extension_split():
    bank = collect_words(_src("url", "https://example.com/assets/config.php"))
    assert "config" in bank.entries
    assert "php" in extension_list(bank)


def test_hashed_asset_name_dropped_but_extension_kept():
    bank = collect_words(_src("url", "https://example.com/static/main." + HEXHASH + ".js"))
    assert "main" in bank.entries
    assert "js" in extension_list(bank)
    assert HEXHASH not in bank.entries


# ── tokenisation ────────────────────────────────────────────────────────────
def test_camelcase_split_keeps_original_and_components():
    bank = collect_words(_src("json", '{"getUserProfile":1}'))
    assert "getUserProfile" in bank.entries
    assert {"get", "user", "profile"} <= set(bank.entries)


def test_snake_and_kebab_and_dotted_split():
    bank = collect_words(_src("json", '{"user_account_id":1,"x":{"first-name":2,"app.version":3}}'))
    assert {"user", "account", "id", "first", "name", "app", "version"} <= set(bank.entries)


def test_pascalcase_and_digits_boundary_split():
    bank = collect_words(_src("json", '{"HTTPResponseV2":1}'))
    words = set(bank.entries)
    assert "v2" in words and "response" in words


def test_json_keys_collected_recursively():
    bank = collect_words(_src("json", '{"outer":{"innerKey":{"deepField":5}}}'))
    assert {"outer", "inner", "key", "deep", "field"} <= set(bank.entries)


# ── html ─────────────────────────────────────────────────────────────────────
def test_html_form_field_names_and_ids():
    html = '<form><input name="emailAddress" id="login-token-field"></form>'
    bank = collect_words(_src("html", html))
    assert {"email", "address", "login", "field"} <= set(bank.entries)


def test_html_action_and_href_paths():
    html = '<form action="/account/settings"></form><a href="/billing/history">h</a>'
    bank = collect_words(_src("html", html))
    assert {"account", "settings", "billing", "history"} <= set(bank.entries)


def test_html_skips_non_path_scheme_links():
    html = '<a href="mailto:person@example.com">m</a><a href="javascript:void(0)">j</a>'
    bank = collect_words(_src("html", html))
    assert "mailto" not in bank.entries
    assert "person" not in bank.entries and "example" not in bank.entries


# ── javascript ────────────────────────────────────────────────────────────────
def test_js_fetch_route_and_params():
    js = 'fetch("/api/v1/projects/"+id+"/members",{method:"POST"});'
    bank = collect_words(_src("js", js, "https://app.example.com/"))
    assert {"api", "projects", "members"} <= set(bank.entries)


def test_js_identifiers_collected():
    js = 'const invoiceTotal = computeShippingCost(order);'
    bank = collect_words(_src("js", js))
    assert {"invoice", "total", "compute", "shipping", "cost", "order"} <= set(bank.entries)


def test_js_reserved_words_filtered():
    js = 'function f(){ return typeof window; } const x = null;'
    bank = collect_words(_src("js", js))
    for noise in ("function", "return", "typeof", "window", "null", "const"):
        assert noise not in bank.entries


def test_graphql_operation_and_field_names():
    gql = "query GetAccount { account { displayName billingEmail } }"
    bank = collect_words(_src("graphql", gql))
    assert {"account", "display", "name", "billing", "email"} <= set(bank.entries)
    assert "query" not in bank.entries


# ── headers ────────────────────────────────────────────────────────────────────
def test_header_names_collected():
    headers = "X-Request-Id: abc\nX-Correlation-Token: def\nContent-Type: application/json"
    bank = collect_words(_src("headers", headers))
    assert {"request", "correlation", "content", "type"} <= set(bank.entries)


def test_header_values_not_collected():
    headers = "X-Trace: " + RANDOM_ID
    bank = collect_words(_src("headers", headers))
    assert RANDOM_ID not in bank.entries
    assert "trace" in bank.entries


# ── api spec ────────────────────────────────────────────────────────────────────
JSON_SPEC = (
    '{"openapi":"3.0.0","paths":{"/pets/{petId}":{"get":{"parameters":'
    '[{"name":"includeStatus","in":"query"}]}},"/owners":{}}}'
)
YAML_SPEC = (
    "openapi: 3.0.0\n"
    "paths:\n"
    "  /pets/{petId}:\n"
    "    get:\n"
    "      parameters:\n"
    "        - name: includeStatus\n"
    "          in: query\n"
    "  /owners:\n"
    "    get: {}\n"
)


def test_api_spec_json_paths_and_params():
    bank = collect_words(_src("api_spec", JSON_SPEC))
    words = set(bank.entries)
    assert {"pets", "owners", "include", "status"} <= words
    assert "paths" not in words and "parameters" not in words


def test_api_spec_yaml_with_pyyaml():
    bank = collect_words(_src("api_spec", YAML_SPEC))
    words = set(bank.entries)
    assert {"pets", "owners"} <= words
    assert "include" in words and "status" in words


def test_api_spec_yaml_fallback_without_pyyaml(monkeypatch):
    monkeypatch.setattr(wb, "_yaml", None)
    bank = collect_words(_src("api_spec", YAML_SPEC))
    words = set(bank.entries)
    assert {"pets", "owners"} <= words  # recovered by the regex fallback
    assert "status" in words and "include" in words


def test_api_resource_singular_plural_variants():
    bank = collect_words(_src("api_spec", JSON_SPEC))
    resources = api_resource_wordlist(bank)
    assert "pets" in resources and "pet" in resources
    assert "owners" in resources and "owner" in resources
    assert "petses" not in resources  # inflector does not double-pluralise


def test_api_resource_rest_suffixes_only_when_observed():
    with_suffix = collect_words(_src("url", "https://example.com/api/orders/search"))
    assert "search" in api_resource_wordlist(with_suffix)
    without = collect_words(_src("url", "https://example.com/api/orders"))
    assert "search" not in api_resource_wordlist(without)


# ── credential / secret filtering (the core guarantee) ────────────────────────
@pytest.mark.parametrize("secret", [STRIPE, AWS, GITHUB, JWT, RANDOM_ID, HEXHASH])
def test_secrets_never_enter_the_bank(secret):
    sources = [
        _src("url", "https://example.com/callback?token=" + secret),
        _src("json", '{"apiKey":"' + secret + '","note":"x"}'),
        _src("js", 'var k = "' + secret + '"; fetch("/api/' + secret + '");'),
        _src("headers", "Authorization: Bearer " + secret),
    ]
    bank = collect_words(sources)
    assert secret not in bank.entries
    # And nowhere in any rendered output.
    text = to_text(path_wordlist(bank) + param_wordlist(bank))
    assert secret not in text


def test_email_addresses_filtered():
    bank = collect_words(_src("json", '{"contact":"john.smith@example.com"}'))
    assert "contact" in bank.entries
    assert "john" not in bank.entries and "smith" not in bank.entries
    assert not any("@" in w for w in bank.entries)


def test_personal_names_in_prose_are_not_scanned():
    # Visible HTML prose is never tokenised; only structured ids are read.
    html = "<p>Written by Alexander Hamilton and Aaron Burr.</p><input name=comment>"
    bank = collect_words(_src("html", html))
    assert "comment" in bank.entries
    assert "alexander" not in bank.entries and "hamilton" not in bank.entries


def test_no_output_word_contains_unsafe_characters():
    bank = collect_words(_src("json", '{"weird key!":1,"ok_name":2}'))
    for word in bank.entries:
        assert wb._SAFE_WORD_RE.fullmatch(word)


def test_long_random_token_in_path_dropped():
    bank = collect_words(_src("url", "https://example.com/reset/" + RANDOM_ID))
    assert "reset" in bank.entries
    assert RANDOM_ID not in bank.entries


# ── options ────────────────────────────────────────────────────────────────────
def test_min_and_max_length_options():
    opt = Options(min_length=4, max_length=6)
    bank = collect_words(_src("json", '{"id":1,"name":2,"identifier":3}'))
    short = set(bank.entries)
    assert "id" in short and "name" in short
    bank2 = collect_words(_src("json", '{"id":1,"name":2,"identifier":3}'), options=opt)
    assert "id" not in bank2.entries         # below min
    assert "name" in bank2.entries
    assert "identifier" not in bank2.entries  # above max


def test_stop_words_removed():
    opt = Options(stop_words={"api", "User"})
    bank = collect_words(_src("url", "https://example.com/api/user/profile"), options=opt)
    assert "api" not in bank.entries
    assert "user" not in bank.entries        # stop words are matched case-insensitively
    assert "profile" in bank.entries


def test_keep_numeric_option():
    # A numeric JSON key reaches word emission (unlike a numeric path segment,
    # which is dropped as an identifier before it can become a word).
    default = collect_words(_src("json", '{"2024":1,"report":2}'))
    assert "2024" not in default.entries
    assert "report" in default.entries
    kept = collect_words(_src("json", '{"2024":1,"report":2}'),
                         options=Options(keep_numeric=True))
    assert "2024" in kept.entries


def test_options_clamp_absurd_lengths():
    opt = Options(min_length=-5, max_length=9999)
    assert opt.min_length >= 1 and opt.max_length <= 128


# ── generators ─────────────────────────────────────────────────────────────────
def _big_bank():
    return collect_words([
        _src("url", "https://api.dev.example.com/api/v1/accounts/7/orders?filterBy=open"),
        _src("html", '<form action="/account/settings"><input name="displayName"></form>'),
        _src("js", 'fetch("/api/v2/projects/"+id+"/members");', "https://app.example.com/"),
        _src("json", '{"invoiceId":1,"lineItems":[{"productSku":"x"}]}'),
        _src("api_spec", JSON_SPEC),
    ])


def test_path_wordlist_respects_max_words():
    bank = _big_bank()
    assert len(path_wordlist(bank, max_words=3)) == 3
    assert path_wordlist(bank, max_words=0) == []


def test_param_wordlist_contents():
    bank = _big_bank()
    params = set(param_wordlist(bank))
    assert "filter" in params and "display" in params


def test_subdomain_wordlist_max_and_labels_only():
    bank = _big_bank()
    subs = subdomain_wordlist(bank, max_words=1)
    assert len(subs) == 1


def test_extension_list_frequency_ranked():
    bank = collect_words([
        _src("url", "https://example.com/a.php"),
        _src("url", "https://example.com/b.php"),
        _src("url", "https://example.com/c.aspx"),
    ])
    exts = extension_list(bank)
    assert exts[0] == "php"   # seen twice, ranked first
    assert "aspx" in exts


def test_generators_return_plain_string_lists():
    bank = _big_bank()
    for fn in (path_wordlist, param_wordlist, subdomain_wordlist, extension_list,
               api_resource_wordlist):
        result = fn(bank)
        assert isinstance(result, list)
        assert all(isinstance(w, str) for w in result)


# ── variants ─────────────────────────────────────────────────────────────────
def test_variants_default_styles():
    assert variants("getUserId") == ["getuserid", "get_user_id", "get-user-id", "getUserId"]


def test_variants_extra_styles_and_dedup():
    out = variants("user_id", styles=("pascal", "screaming", "dot", "lower"))
    assert out == ["UserId", "USER_ID", "user.id", "userid"]


def test_variants_empty_and_nonstring():
    assert variants("") == []
    assert variants(None) == []
    assert variants("!!!") == []


def test_variants_unknown_style_ignored():
    assert variants("a_b", styles=("bogus", "snake")) == ["a_b"]


# ── backup name candidates ────────────────────────────────────────────────────
def test_backup_candidates_for_observed_file():
    cands = backup_name_candidates(["https://example.com/config.php"])
    names = [c.candidate for c in cands]
    assert "config.php~" in names
    assert "config.php.bak" in names
    assert "config.php.old" in names
    assert "config.php.swp" in names
    assert all(isinstance(c, BackupCandidate) for c in cands)
    assert all(c.note for c in cands)


def test_backup_candidates_capped_per_url():
    cands = backup_name_candidates(["https://example.com/x.js"], max_per_url=2)
    assert len(cands) == 2


def test_backup_candidates_skip_extensionless_and_dirs():
    cands = backup_name_candidates([
        "https://example.com/admin",        # no extension
        "https://example.com/assets/",      # directory
        "https://example.com/.htaccess",    # dotfile, no stem
    ])
    assert cands == []


def test_backup_candidates_overall_cap():
    urls = ["https://example.com/f{0}.php".format(i) for i in range(200)]
    cands = backup_name_candidates(urls, max_per_url=6)
    assert len(cands) <= wb._MAX_BACKUP_TOTAL


def test_backup_candidates_string_input():
    cands = backup_name_candidates("https://example.com/a.php")
    assert cands and cands[0].candidate.startswith("a.php")


# ── rank, stats, to_text, merge ───────────────────────────────────────────────
def test_rank_scores_and_order():
    bank = _big_bank()
    ranked = rank(bank)
    assert all(isinstance(r, RankedWord) for r in ranked)
    scores = [r.score for r in ranked]
    assert scores == sorted(scores, reverse=True)
    assert all(1 <= r.score <= 99 for r in ranked)
    assert all(r.reason for r in ranked)


def test_rank_downweights_common_words():
    bank = collect_words([
        _src("url", "https://example.com/api"),
        _src("json", '{"customResourceName":1}'),
    ])
    by_word = {r.word: r.score for r in rank(bank)}
    # "api" is common and down-weighted; a specific resource word scores higher.
    assert by_word["api"] < by_word["custom"]


def test_stats_shape():
    bank = _big_bank()
    s = stats(bank)
    assert s["words"] == len(bank.entries)
    assert s["n_sources"] == 5
    assert set(s["by_kind"]) == set(wb.PROVENANCE)
    assert s["params"] == s["by_kind"]["param"]
    assert s["occurrences"] >= s["words"]


def test_to_text_one_per_line_dedup_and_safe():
    text = to_text(["alpha", "beta", "alpha", "bad word", "ok-name"])
    lines = text.split("\n")
    assert lines == ["alpha", "beta", "ok-name"]
    assert "bad word" not in text


def test_to_text_nonstring_and_single():
    assert to_text("solo") == "solo"
    assert to_text(123) == "123"


def test_merge_sums_counts_and_unions_kinds():
    a = collect_words(_src("url", "https://example.com/api/orders"))
    b = collect_words(_src("json", '{"orders":1}'))
    m = merge(a, b)
    assert m.n_sources == 2
    stat = m.entries["orders"]
    assert stat.count == a.entries["orders"].count + b.entries["orders"].count
    assert {"path", "json_key"} <= stat.kinds


def test_merge_with_non_bank_is_safe():
    a = collect_words(_src("url", "https://example.com/api/orders"))
    assert merge(a, None).entries == a.entries


# ── serialisation ──────────────────────────────────────────────────────────────
def test_to_dict_roundtrips_are_json_safe():
    import json
    bank = _big_bank()
    json.dumps(bank.to_dict())
    json.dumps([r.to_dict() for r in rank(bank)])
    json.dumps([c.to_dict() for c in backup_name_candidates(["https://example.com/a.php"])])
    json.dumps(WordSource("url", "x").to_dict())
    assert WordStat("w", 1, 1, frozenset({"path"})).to_dict()["kinds"] == ["path"]


# ── determinism ────────────────────────────────────────────────────────────────
def test_collection_is_deterministic():
    srcs = [
        _src("url", "https://api.example.com/accounts/5/orders?sort=date"),
        _src("js", 'fetch("/api/v2/widgets/"+id);'),
        _src("json", '{"userName":1,"accountId":2}'),
    ]
    first = collect_words(srcs).to_dict()
    for _ in range(3):
        assert collect_words(srcs).to_dict() == first


def test_generated_lists_are_deterministic():
    bank = _big_bank()
    assert path_wordlist(bank) == path_wordlist(bank)
    assert rank(bank) == rank(bank)
    assert api_resource_wordlist(bank) == api_resource_wordlist(bank)


# ── malformed / hostile input ────────────────────────────────────────────────
def test_malformed_url_does_not_crash():
    for bad in ["http://", "://nohost", "ht!tp://x", "https://[::bad]/x", "not a url at all"]:
        collect_words(_src("url", bad))  # must not raise


def test_malformed_json_falls_back_without_crash():
    bank = collect_words(_src("json", '{"broken": '))
    assert isinstance(bank, WordBank)


def test_unknown_source_kind_skipped():
    bank = collect_words([_src("binary", "\x00\x01\x02"), _src("url", "https://x.example.com/ok")])
    assert "ok" in bank.entries
    assert bank.n_sources == 1


def test_non_wordsource_items_skipped():
    bank = collect_words([{"kind": "url", "text": "x"}, 42, None,
                          _src("url", "https://x.example.com/good")])
    assert "good" in bank.entries
    assert bank.n_sources == 1


def test_yaml_bomb_markers_rejected_by_precheck():
    assert wb._safe_for_yaml("x: !!python/object/apply:os.system []") is False
    assert wb._safe_for_yaml("a: 1") is True


def test_deeply_nested_json_bounded():
    payload = "[" * 5000 + "]" * 5000
    bank = collect_words(_src("json", payload))  # must not recurse/crash
    assert isinstance(bank, WordBank)


def test_control_characters_do_not_leak():
    # The key contains an embedded tab once the (valid) JSON is parsed.
    bank = collect_words(_src("json", '{"na\\tme":"v","clean":1}'))
    assert "clean" in bank.entries
    for word in bank.entries:
        assert all(c.isprintable() for c in word)


def test_oversized_token_ignored():
    huge = "a" * 5000
    bank = collect_words(_src("json", '{"' + huge + '":1,"short":2}'))
    assert "short" in bank.entries
    assert huge not in bank.entries


# ── performance guard ─────────────────────────────────────────────────────────
def test_performance_on_five_megabytes_under_three_seconds():
    chunk = (
        'fetch("/api/v1/users/"+id+"/orders?limit=10",{method:"POST"});'
        'const invoiceTotalAmount = computeShippingCost(orderLineItem);'
        '{"path":"/admin/settings","displayName":"x"};'
    )
    big_js = chunk * (5_000_000 // len(chunk) + 1)
    big_json = '{"a":{"nestedFieldName":1,"anotherKey":2}}' * 20_000
    sources = [
        _src("js", big_js[:2_000_000], "https://app.example.com/"),
        _src("js", big_js[2_000_000:4_000_000], "https://app.example.com/"),
        _src("json", big_json[:1_200_000]),
    ]
    start = time.perf_counter()
    bank = collect_words(sources)
    path_wordlist(bank)
    param_wordlist(bank)
    rank(bank)
    elapsed = time.perf_counter() - start
    assert elapsed < 3.0, "took {0:.2f}s".format(elapsed)
    assert bank.entries
