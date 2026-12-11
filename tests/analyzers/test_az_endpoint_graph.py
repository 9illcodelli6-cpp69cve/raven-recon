"""API surface map: segment typing, templated routes, folding, review views, redaction, bounds."""
import json
import socket
import time
from urllib.parse import urlsplit

import pytest

from raven.analysis import family
from raven.analyzers import endpoint_graph as eg
from raven.analyzers.base import Signal
from raven.analyzers.endpoint_graph import (
    AuthRow,
    Coverage,
    EndpointMap,
    HostSummary,
    IdRoute,
    InterestingRoute,
    MapStats,
    Resource,
    Route,
    VersionSibling,
    classify_segment,
    route_template,
)
from raven.importers.base import ImportedRequest
from raven.scope import Scope

# Credential-shaped test values are assembled from pieces on purpose.
API_KEY = "sk_" "live_" + "a1B2c3D4" * 4
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0In0" + "." + "sIgNaTuRe1234567890abcXYZ"
SESSION = "S3ss10nC00kieValue" + "ThatMustNotLeak99"
HEX_SIG = "9f" * 20
UUID_A = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
UUID_B = "0b5f5a52-93c1-4c0e-8a55-1d2b3c4d5e6f"
HOST = "api.example.com"
BASE = "https://" + HOST


def obs(method, path, status=200, **extra):
    item = {"method": method, "url": BASE + path, "status": status}
    item.update(extra)
    return item


def paths(emap, host=None):
    return [route.path for route in emap.routes(host)]


def one(emap, path, host=HOST):
    found = [route for route in emap.routes(host) if route.path == path]
    assert len(found) == 1, (path, paths(emap, host))
    return found[0]


def everything(emap):
    """Every public output of a map as one JSON text (also proves it serialises)."""
    blob = {
        "map": emap.to_dict(),
        "resources": [r.to_dict() for r in emap.resources()],
        "versions": [r.to_dict() for r in emap.version_siblings()],
        "interesting": [r.to_dict() for r in emap.interesting_routes()],
        "ids": [r.to_dict() for r in emap.id_bearing_routes()],
        "auth": [r.to_dict() for r in emap.auth_matrix()],
        "hosts": [r.to_dict() for r in emap.host_summary()],
        "signals": [s.to_dict() for s in emap.to_signals(top=500)],
        "openapi": emap.to_openapi_stub(),
        "trees": [emap.render_tree(h, max_depth=30, max_children=500) for h in emap.hosts()],
        "coverage": emap.coverage([]).to_dict(),
        "stats": emap.stats.to_dict(),
    }
    return json.dumps(blob, sort_keys=True, ensure_ascii=False)


# --------------------------------------------------------------------------- segment typing

@pytest.mark.parametrize("segment, expected", [
    ("users", ("literal", "users")),
    ("42", ("int", "{id}")),
    ("00042", ("int", "{id}")),
    (UUID_A, ("uuid", "{uuid}")),
    (UUID_A.upper(), ("uuid", "{uuid}")),
    ("d41d8cd98f00b204e9800998ecf8427e", ("hash", "{hash}")),
    ("507f1f77bcf86cd799439011", ("hash", "{hash}")),
    ("dGhpc0lzQVRva2VuMTIzNDU2", ("base64", "{token}")),
    ("sess_9f8a7b6c5d4e3f2a1b0c", ("base64", "{token}")),
    ("cus_9s6XKzkNRiz8i3", ("base64", "{token}")),
    ("a.b+c@example.com", ("email", "{email}")),
    ("a.b%40example.com", ("email", "{email}")),
    ("x" * (eg.MAX_SEGMENT_CHARS + 1), ("opaque", "{blob}")),
])
def test_identifier_shapes(segment, expected):
    assert classify_segment(segment, index=3, previous="things") == expected


@pytest.mark.parametrize("segment, kwargs, expected", [
    ("v1", {"index": 1, "previous": "api"}, ("version", "v1")),
    ("V2", {"index": 0}, ("version", "V2")),
    ("v2beta1", {"index": 4}, ("version", "v2beta1")),
    ("v1.1", {"index": 1}, ("version", "v1.1")),
    ("1.2", {"index": 2}, ("version", "1.2")),
    ("2", {"index": 1, "previous": "api"}, ("version", "2")),
    ("2", {"index": 2, "previous": "api"}, ("version", "2")),
    ("2", {"index": 1, "previous": "users"}, ("int", "{id}")),
    ("123", {"index": 1, "previous": "api"}, ("int", "{id}")),
    ("2024-01-01", {"index": 0}, ("version", "2024-01-01")),
    ("2024-01-01", {"index": 1, "previous": "api"}, ("version", "2024-01-01")),
    ("2024-01-01", {"index": 3, "previous": "reports"}, ("date", "{date}")),
    ("2024-01-31T10:20:30Z", {"index": 3}, ("date", "{date}")),
    ("2024-13-01", {"index": 3}, ("literal", "2024-13-01")),
])
def test_versions_and_dates(segment, kwargs, expected):
    assert classify_segment(segment, **kwargs) == expected


@pytest.mark.parametrize("segment, kwargs, expected", [
    ("en-US", {"index": 0}, "locale"),
    ("pt_BR", {"index": 2}, "locale"),
    ("en-gb", {"index": 1}, "locale"),
    ("en", {"index": 0}, "locale"),
    ("en", {"index": 2}, "literal"),       # a bare two-letter word is only a locale as the first segment
    ("id", {"index": 0}, "literal"),       # ambiguous codes are never taken as a bare locale
    ("go-to", {"index": 1}, "literal"),
])
def test_locales(segment, kwargs, expected):
    assert classify_segment(segment, **kwargs)[0] == expected


@pytest.mark.parametrize("segment, expected", [
    ("report.pdf", ("file", "report.pdf")),
    ("123.pdf", ("file", "{id}.pdf")),
    (UUID_A + ".json", ("file", "{uuid}.json")),
    ("main.4f3a9c1b.chunk.js", ("file", "main.{hash}.chunk.js")),
    ("app-Bx7kQ2a9.css", ("file", "app-{hash}.css")),
    ("jquery-3.6.0.min.js", ("file", "jquery-3.6.0.min.js")),
    ("IMG_20240101_123456.jpg", ("file", "IMG_20240101_123456.jpg")),
    ("invoice_0123456789abcdef0123.pdf", ("file", "invoice_{hash}.pdf")),
    ("dGhpc0lzQVRva2VuMTIzNDU2.json", ("file", "{token}.json")),
    ("backup.sql", ("file", "backup.sql")),
    ("john.doe", ("literal", "john.doe")),
])
def test_files_and_hashed_assets(segment, expected):
    assert classify_segment(segment, index=2) == expected


@pytest.mark.parametrize("segment", [
    "my-first-blog-post", "reset-password", "post-123", "abc123", "oauth2", "my-post-about-2024-trends",
    "utm_campaign_2024_spring_sale", "some_really_long_function_name_v2",
])
def test_slug_like_words_stay_literal_until_cardinality_says_otherwise(segment):
    assert classify_segment(segment, index=2) == ("literal", segment)


def test_hostile_literals_cannot_forge_placeholders_or_terminal_sequences():
    assert classify_segment("{id}", index=2) == ("literal", "%7Bid%7D")
    assert classify_segment("a b", index=2) == ("literal", "a%20b")
    assert classify_segment("caf" + chr(0xE9), index=2) == ("literal", "caf%C3%A9")
    kind, text = classify_segment("\x1b[31mred\x07", index=2)
    assert kind == "literal" and "\x1b" not in text and "\x07" not in text
    assert classify_segment("a/b", index=2) == ("literal", "a%2Fb")
    assert classify_segment("", index=2) == ("literal", "")
    assert classify_segment(b"\xff\xfe", index=2)[0] == "literal"
    assert classify_segment("12;jsessionid=" + SESSION, index=2) == ("int", "{id}")


@pytest.mark.parametrize("url", [
    "https://x.test/users/12/orders/" + UUID_A + "?b=1&a=2",
    "https://x.test/a/00123/b",
    "https://x.test/shop/items/7/reviews/9",
    "https://x.test/",
    "https://x.test/plain/words/only",
])
def test_route_template_matches_raven_family_for_ids_and_uuids(url):
    assert route_template(url) == urlsplit(family(url)).path


@pytest.mark.parametrize("bad", ["", None, 7, "x" * 9000, "https://x.test/a\x00b", "https://x.test/a b"])
def test_route_template_returns_empty_for_unusable_input(bad):
    assert route_template(bad) == ""


def test_route_template_accepts_bare_paths():
    assert route_template("/api/v2/users/5/orders/9") == "/api/v2/users/{id}/orders/{id}"


# --------------------------------------------------------------------------- building the map

def test_templated_route_collects_counts_methods_statuses_and_params():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/v2/users/1/orders/10?expand=items&page=1"),
        obs("GET", "/api/v2/users/2/orders/11?expand=items", 404),
        obs("DELETE", "/api/v2/users/2/orders/12", 204),
        obs("GET", "/api/v2/users/3"),
    ])
    route = one(emap, "/api/v2/users/{id}/orders/{id}")
    assert isinstance(route, Route)
    assert route.observations == 3
    assert route.methods == {"GET": 2, "DELETE": 1}
    assert route.statuses == {"200": 1, "204": 1, "404": 1}
    assert route.params == ("expand", "page")
    assert route.kinds == ("literal", "version", "literal", "int", "literal", "int")
    assert route.examples[0] == BASE + "/api/v2/users/1/orders/10?expand=items&page=1"
    assert paths(emap) == ["/api/v2/users/{id}", "/api/v2/users/{id}/orders/{id}"]
    assert emap.stats == MapStats(observations=4, accepted=4, hosts=1, routes=2)


def test_plain_url_strings_have_no_method_or_status():
    emap = EndpointMap.from_observations([BASE + "/health", BASE + "/health"])
    route = one(emap, "/health")
    assert route.methods == {"?": 2}
    assert route.statuses == {"unknown": 2}
    assert len(route.examples) == 1


def test_observation_fields_are_normalised():
    emap = EndpointMap.from_observations([
        {"method": "get", "url": BASE + "/a", "status": "200", "content_type": "Application/JSON; charset=utf-8",
         "source": "har"},
        {"method": "BREW", "url": BASE + "/a", "status": 999, "content_type": "not a type", "source": "  "},
        {"method": None, "url": BASE + "/a", "status": True, "content_type": 5, "source": 7},
        {"method": "POST", "url": BASE + "/a", "response_status": 201},
    ])
    route = one(emap, "/a")
    assert route.methods == {"GET": 1, "POST": 1, "OTHER": 1, "?": 1}
    assert route.statuses == {"200": 1, "201": 1, "unknown": 2}
    assert route.content_types == ("application/json",)
    assert route.sources == ("har",)


def test_imported_requests_are_accepted_and_auth_is_read_from_headers():
    items = [
        ImportedRequest("GET", BASE + "/me", headers={"Authorization": "Bearer " + JWT}, source="har",
                        response_status=200, response_headers={"Content-Type": "application/json"}),
        ImportedRequest("GET", BASE + "/me", headers={"Accept": "*/*"}, source="har", response_status=200),
        ImportedRequest("GET", BASE + "/me", response_status=200),          # no headers: auth unknown
    ]
    emap = EndpointMap.from_observations(items)
    route = one(emap, "/me")
    assert route.observations == 3 and route.content_types == ("application/json",)
    rows = emap.auth_matrix()
    assert [(r.method, r.with_auth, r.without_auth, r.observation) for r in rows] == [
        ("GET", {"200": 1}, {"200": 1}, "success-both"),
    ]
    assert JWT not in everything(emap)


def test_host_keys_drop_default_ports_credentials_and_case():
    emap = EndpointMap.from_observations([
        "https://API.Example.com:443/a",
        "http://api.example.com:80/a",
        "https://user:" + API_KEY + "@api.example.com/a",
        "https://api.example.com:8443/a",
        "https://[2001:db8::1]:8443/a",
    ])
    assert emap.hosts() == ["[2001:db8::1]:8443", "api.example.com", "api.example.com:8443"]
    summary = emap.host_summary("api.example.com")[0]
    assert summary.schemes == ("http", "https") and summary.observations == 3
    assert API_KEY not in everything(emap)


@pytest.mark.parametrize("item", [
    None, 5, 3.5, [], ("a",), object(), "", "not a url", "/relative/path", "//host.test/x", "ftp://x.test/a",
    "javascript:alert(1)", "https://", "https:///nohost", "https://[::1/x", "https://x.test:99999/a",
    "https://x.test:abc/a", "https://exa mple.test/a", "https://x.test/a\nb", "https://x.test/a\\b",
    "https://-bad-.test/a", {"url": None}, {"method": "GET"}, {"url": 5}, {"url": ["https://x.test/"]},
])
def test_malformed_items_are_counted_not_raised(item):
    emap = EndpointMap.from_observations([item, BASE + "/ok"])
    assert emap.stats.observations == 2
    assert emap.stats.accepted == 1 and emap.stats.invalid == 1
    assert paths(emap) == ["/ok"]


def test_oversized_urls_are_counted_separately():
    emap = EndpointMap.from_observations([BASE + "/" + "a" * eg.MAX_URL_CHARS, {"url": BASE + "/?" + "b" * 9000}])
    assert emap.stats.oversized == 2 and emap.stats.accepted == 0 and emap.routes() == []


def test_items_argument_forms():
    assert EndpointMap.from_observations(None).routes() == []
    assert EndpointMap.from_observations([]).stats == MapStats()
    assert paths(EndpointMap.from_observations(BASE + "/single")) == ["/single"]
    assert paths(EndpointMap.from_observations({"url": BASE + "/single", "method": "GET"})) == ["/single"]
    assert paths(EndpointMap.from_observations(b"https://api.example.com/bytes")) == ["/bytes"]
    assert paths(EndpointMap.from_observations(u for u in [BASE + "/gen"])) == ["/gen"]
    with pytest.raises(TypeError):
        EndpointMap.from_observations(42)


def test_base_resolves_relative_urls_and_rejects_other_schemes():
    emap = EndpointMap.from_observations(
        ["/api/users/1", "users/2?x=1", "//other.test/x", "javascript:alert(1)", "mailto:a@b.test"],
        base="https://base.test/app/index.html",
    )
    assert emap.stats.accepted == 3 and emap.stats.invalid == 2
    assert paths(emap, "base.test") == ["/api/users/{id}", "/app/users/{id}"]
    assert paths(emap, "other.test") == ["/x"]
    for bad in ("ftp://x.test/", "/only/a/path", "https://x.test/a b", ""):
        with pytest.raises(ValueError):
            EndpointMap.from_observations([], base=bad)


def test_scope_drops_out_of_scope_observations_with_a_count():
    scope = Scope(["*.in.test"], ["no.in.test"], [443])
    emap = EndpointMap.from_observations([
        "https://a.in.test/x",
        "https://b.in.test/y",
        "https://no.in.test/x",                 # excluded
        "https://evil.test/x",                  # not included
        "http://a.in.test/x",                   # port 80 is not in scope
        "https://a.in.test:8443/x",             # nor is 8443
        "https://a.in.test@evil.test/x",        # the host is evil.test
        "https://in.test/x",                    # the wildcard does not cover the apex
    ], scope=scope)
    assert emap.hosts() == ["a.in.test", "b.in.test"]
    assert emap.stats.accepted == 2 and emap.stats.out_of_scope == 6 and emap.stats.invalid == 0


def test_a_scope_that_raises_is_treated_as_out_of_scope():
    class Broken:
        def allows_url(self, url):
            raise RuntimeError("boom")

    emap = EndpointMap.from_observations([BASE + "/a"], scope=Broken())
    assert emap.stats.out_of_scope == 1 and emap.routes() == []


def test_path_normalisation_root_empty_segments_and_fragments():
    emap = EndpointMap.from_observations([
        BASE, BASE + "/", BASE + "?q=1", BASE + "#frag",
        BASE + "//users///7/", BASE + "/users/8#section",
    ])
    assert paths(emap) == ["/", "/users/{id}"]
    assert one(emap, "/").observations == 4
    assert one(emap, "/").params == ("q",)


def test_paths_deeper_than_the_cap_end_in_rest():
    deep = BASE + "/" + "/".join(f"s{i}" for i in range(eg.MAX_PATH_SEGMENTS + 40))
    emap = EndpointMap.from_observations([deep, deep + "/more"], slug_fold=0)
    assert len(emap.routes()) == 1
    route = emap.routes()[0]
    assert route.path.endswith("/{rest}") and route.observations == 2
    assert len(route.kinds) == eg.MAX_PATH_SEGMENTS + 1 and route.kinds[-1] == "rest"
    assert emap.route_for(deep) == route.path
    assert "{rest}" in emap.render_tree(HOST, max_depth=99)


def test_parameter_names_are_bounded_per_route():
    query = "&".join(f"p{i}=1" for i in range(60))
    more = "&".join(f"q{i}=1" for i in range(60))
    emap = EndpointMap.from_observations([BASE + "/s?" + query, BASE + "/s?" + more])
    route = one(emap, "/s")
    assert len(route.params) == eg.MAX_PARAMS_PER_ROUTE
    assert route.params_omitted == 20


def test_query_pairs_beyond_the_cap_are_ignored():
    query = "&".join(f"k{i:03d}=1" for i in range(500))
    route = one(EndpointMap.from_observations([BASE + "/s?" + query]), "/s")
    assert len(route.params) == eg.MAX_QUERY_PAIRS and "k499" not in route.params


def test_examples_keep_the_three_smallest_urls_in_any_order():
    urls = [BASE + f"/items/{i}" for i in (50, 7, 300, 12, 9, 1000)]
    forward = one(EndpointMap.from_observations(urls), "/items/{id}")
    backward = one(EndpointMap.from_observations(urls[::-1]), "/items/{id}")
    assert forward.examples == backward.examples
    assert forward.examples == (BASE + "/items/1000", BASE + "/items/12", BASE + "/items/300")
    assert len(forward.examples) == eg.MAX_EXAMPLES


# --------------------------------------------------------------------------- redaction

def test_secrets_never_reach_any_output():
    url = (
        "https://user:" + API_KEY + "@" + HOST + "/reset/" + JWT + "/confirm;jsessionid=" + SESSION
        + "?api_key=" + API_KEY + "&password=hunter2hunter2&sig=" + HEX_SIG + "&plain=" + AWS_ID
        + "&next=https://example.com/home&q=hello+world#access_token=" + API_KEY
    )
    emap = EndpointMap.from_observations([
        url,
        {"method": "GET", "url": BASE + "/dl/" + API_KEY, "status": 200, "auth": True, "source": API_KEY},
        {"method": "GET", "url": BASE + "/dl/" + API_KEY, "status": 200, "auth": False},
        BASE + "/files/" + HEX_SIG + "/raw",
    ])
    text = everything(emap)
    for secret in (API_KEY, JWT, SESSION, HEX_SIG, AWS_ID, "hunter2hunter2"):
        assert secret not in text
    route = one(emap, "/reset/{token}/confirm")
    example = route.examples[0]
    assert "next=https://example.com/home" in example and "q=hello+world" in example
    assert "api_key=" in example and "[redacted" in example and "#" not in example
    assert route.params == ("api_key", "next", "password", "plain", "q", "sig")
    assert "/dl/{token}" in paths(emap) and "/files/{hash}/raw" in paths(emap)


def test_a_bare_token_used_as_a_parameter_name_is_redacted():
    emap = EndpointMap.from_observations([BASE + "/cb?" + API_KEY + "=1&" + JWT])
    route = one(emap, "/cb")
    assert all("[redacted" in name for name in route.params) and len(route.params) == 2
    assert API_KEY not in everything(emap) and JWT not in everything(emap)
    assert emap.to_openapi_stub()["paths"]["/cb"]["parameters"] == []


def test_ordinary_values_are_not_redacted():
    emap = EndpointMap.from_observations([
        BASE + "/search?q=red+shoes&page=2&sort=price_desc&id=" + UUID_A + "&when=2024-01-01T00:00:00Z",
    ])
    assert one(emap, "/search").examples == (
        BASE + "/search?q=red+shoes&page=2&sort=price_desc&id=" + UUID_A + "&when=2024-01-01T00:00:00Z",
    )


def test_path_examples_hide_token_named_files_but_keep_slugs_and_hashed_assets():
    emap = EndpointMap.from_observations([
        BASE + "/blog/my-post-about-2024-trends",
        BASE + "/static/main.4f3a9c1b2d5e6f70a1b2.chunk.js",
        BASE + "/exports/invoice_0123456789abcdef0123.pdf",
        BASE + "/exports/" + API_KEY + ".json",
    ])
    examples = {route.path: route.examples[0] for route in emap.routes()}
    assert examples["/blog/my-post-about-2024-trends"] == BASE + "/blog/my-post-about-2024-trends"
    assert examples["/static/main.{hash}.chunk.js"] == BASE + "/static/main.4f3a9c1b2d5e6f70a1b2.chunk.js"
    assert "0123456789abcdef0123" not in examples["/exports/invoice_{hash}.pdf"]
    assert "[redacted" in examples["/exports/sk_" "live_{hash}.json"] and API_KEY not in everything(emap)


def test_matrix_parameters_are_shown_by_name_only():
    emap = EndpointMap.from_observations([
        BASE + "/app/;/page;v=2;" + SESSION + ";jsessionid=" + SESSION,
    ])
    route = emap.routes()[0]
    assert route.path == "/app/%3B/page"
    assert route.examples[0].startswith(BASE + "/app/;/page;v=*;S3ss")
    assert route.examples[0].count("[redacted") == 2 and SESSION not in everything(emap)


def test_matrix_parameter_values_never_enter_identifier_samples():
    emap = EndpointMap.from_observations([BASE + f"/users/{i};jsessionid=" + SESSION for i in (1, 2, 3)])
    found = emap.id_bearing_routes()[0]
    assert found.slots[0].sample == ("1", "2", "3") and found.slots[0].distinct == 3
    assert SESSION not in everything(emap)


# --------------------------------------------------------------------------- cardinality folding

def test_slug_shaped_siblings_fold_at_the_threshold_only():
    titles = ["how-to-bake-bread", "why-rust-is-fast", "ten-tips-for-hiking", "my-trip-to-rome", "a-guide-to-tea"]
    few = EndpointMap.from_observations([BASE + "/blog/" + t for t in titles[:4]])
    assert paths(few) == sorted("/blog/" + t for t in titles[:4]) and few.stats.folded_literals == 0
    many = EndpointMap.from_observations([BASE + "/blog/" + t for t in titles])
    assert paths(many) == ["/blog/{slug}"]
    route = one(many, "/blog/{slug}")
    assert route.observations == 5 and route.folded == 5 and route.kinds == ("literal", "slug")
    assert many.stats.folded_literals == 5
    assert many.id_bearing_routes()[0].slots[0].sample == tuple(sorted(titles))


def test_digit_bearing_siblings_fold_into_name_and_keep_their_subtrees():
    emap = EndpointMap.from_observations(
        [BASE + f"/u/user{i}x/profile" for i in range(6)] + [BASE + "/u/user1x/settings"]
    )
    assert paths(emap) == ["/u/{name}/profile", "/u/{name}/settings"]
    assert one(emap, "/u/{name}/profile").observations == 6


def test_any_literals_fold_at_the_literal_threshold():
    names = [f"{a}{b}" for a in "abcdefgh" for b in "klmnopq"]                  # 56 plain words
    emap = EndpointMap.from_observations([BASE + "/people/" + n for n in names])
    assert paths(emap) == ["/people/{name}"]
    below = EndpointMap.from_observations([BASE + "/people/" + n for n in names[:eg.LITERAL_FOLD - 1]])
    assert len(paths(below)) == eg.LITERAL_FOLD - 1


def test_collection_words_with_items_below_are_never_folded():
    names = [f"res{a}{b}" for a in "abcdefgh" for b in "klmnopq"]
    emap = EndpointMap.from_observations([BASE + f"/api/{n}/7" for n in names])
    assert emap.stats.folded_literals == 0
    assert "/api/resak/{id}" in paths(emap) and len(paths(emap)) == len(names)


def test_folding_can_be_disabled_and_thresholds_are_validated():
    urls = [BASE + f"/blog/post-number-{w}" for w in ("one", "two", "three", "four", "five", "six")]
    assert len(paths(EndpointMap.from_observations(urls, slug_fold=0))) == 6
    assert paths(EndpointMap.from_observations(urls, slug_fold=6)) == ["/blog/{slug}"]
    assert len(paths(EndpointMap.from_observations(urls, slug_fold=7))) == 6
    with pytest.raises(ValueError):
        EndpointMap.from_observations(urls, slug_fold="many")
    with pytest.raises(ValueError):
        EndpointMap.from_observations(urls, literal_fold=None)


def test_many_files_of_one_extension_fold_and_date_archives_fold():
    words = [f"{a}{b}" for a in "abcdefgh" for b in "klmnopq"]
    emap = EndpointMap.from_observations(
        [BASE + f"/img/{w}.jpg" for w in words] + [BASE + "/img/logo.svg"]
        + [f"https://blog.test/2024-01-{d:02d}/entry" for d in range(1, 9)]
    )
    assert paths(emap, HOST) == ["/img/logo.svg", "/img/{name}.jpg"]
    assert paths(emap, "blog.test") == ["/{date}/entry"]
    assert one(emap, "/{date}/entry", "blog.test").observations == 8


def test_route_for_maps_concrete_urls_onto_observed_routes():
    emap = EndpointMap.from_observations(
        [BASE + f"/blog/post-about-topic-{w}" for w in "abcdef"] + [BASE + "/api/v1/users/5/orders/6"]
    )
    assert emap.route_for(BASE + "/blog/some-other-new-post") == "/blog/{slug}"
    assert emap.route_for("/api/v1/users/999/orders/1?x=1") == "/api/v1/users/{id}/orders/{id}"
    assert emap.route_for("/api/v1/users/{user_id}/orders/{order_id}") == "/api/v1/users/{id}/orders/{id}"
    assert emap.route_for("/api/v1/users/5") is None            # a prefix that was never requested itself
    assert emap.route_for("https://other.test/blog/x-y-z") is None
    for bad in (None, "", "ftp://x/y", "no-slash", "x" * 9000, "/a b"):
        assert emap.route_for(bad) is None


# --------------------------------------------------------------------------- resources

def test_resources_report_crud_seen_and_not_observed():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/users"), obs("POST", "/api/users", 201),
        obs("GET", "/api/users/1"), obs("PATCH", "/api/users/1"),
    ])
    resources = emap.resources()
    assert len(resources) == 1 and isinstance(resources[0], Resource)
    users = resources[0]
    assert (users.name, users.kind, users.collection, users.item) == ("users", "collection", "/api/users",
                                                                     "/api/users/{id}")
    assert users.collection_observed and users.item_observed
    assert users.collection_methods == ("GET", "POST") and users.item_methods == ("GET", "PATCH")
    assert users.operations == ("list", "create", "read", "update")
    assert users.not_observed == ("delete",)
    assert "Not observed: delete" in users.note and "describes this capture" in users.note


def test_resources_follow_nested_ownership_chains():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/v2/users/1/orders/10/items/100"),
        obs("GET", "/api/v2/users/1/orders"),
        obs("POST", "/api/v2/users/1/orders/10/cancel"),
    ])
    by_chain = {r.chain: r for r in emap.resources()}
    assert sorted(by_chain) == ["users", "users -> orders", "users -> orders -> cancel", "users -> orders -> items"]
    items = by_chain["users -> orders -> items"]
    assert items.parents == ("users", "orders") and items.item == "/api/v2/users/{id}/orders/{id}/items/{id}"
    assert not items.collection_observed and items.operations == ("read",)
    assert by_chain["users"].collection_observed is False and by_chain["users"].operations == ()
    cancel = by_chain["users -> orders -> cancel"]
    assert cancel.kind == "sub-resource" and cancel.item == "" and cancel.not_observed == ()
    assert "nested collection or an action" in cancel.note


def test_resources_do_not_guess_when_methods_were_not_recorded():
    emap = EndpointMap.from_observations([BASE + "/teams", BASE + "/teams/" + UUID_A])
    team = emap.resources()[0]
    assert team.item == "/teams/{uuid}" and team.not_observed == () and team.operations == ()
    assert "not recorded" in team.note


def test_resource_wording_never_claims_missing_protection():
    emap = EndpointMap.from_observations([obs("GET", "/api/users/1"), obs("DELETE", "/api/orders/2", 204)])
    text = json.dumps([r.to_dict() for r in emap.resources()]).lower()
    assert "not observed" in text
    for phrase in ("missing", "unprotected", "vulnerab", "lacks"):
        assert phrase not in text


# --------------------------------------------------------------------------- version siblings

def test_version_siblings_and_routes_seen_under_an_older_version_only():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/v1/users/1"), obs("GET", "/api/v2/users/1"), obs("PUT", "/api/v2/users/1"),
        obs("GET", "/api/v1/export"), obs("GET", "/api/v2/reports"),
    ])
    siblings = emap.version_siblings()
    assert all(isinstance(s, VersionSibling) for s in siblings)
    assert [(s.route, s.kind, s.versions, s.not_observed_in, s.only_older) for s in siblings] == [
        ("/api/{version}/export", "single-version", ("v1",), ("v2",), True),
        ("/api/{version}/users/{id}", "multi-version", ("v1", "v2"), (), False),
        ("/api/{version}/reports", "single-version", ("v2",), ("v1",), False),
    ]
    assert siblings[1].methods_by_version == {"v1": ["GET"], "v2": ["GET", "PUT"]}
    assert "older versions sometimes lack newer checks" in siblings[1].note
    assert "not a finding" in siblings[0].note


def test_versions_sort_numerically_and_a_single_version_yields_nothing():
    emap = EndpointMap.from_observations([BASE + f"/api/v{n}/ping" for n in (10, 2, 1)] + [BASE + "/api/v2/old"])
    siblings = {s.route: s for s in emap.version_siblings()}
    assert siblings["/api/{version}/ping"].versions == ("v1", "v2", "v10")
    assert siblings["/api/{version}/old"].not_observed_in == ("v1", "v10")
    assert siblings["/api/{version}/old"].only_older is True
    assert EndpointMap.from_observations([BASE + "/api/v1/a", BASE + "/api/v1/b"]).version_siblings() == []
    assert emap.host_summary()[0].versions == ("v1", "v2", "v10")


# --------------------------------------------------------------------------- interesting routes

@pytest.mark.parametrize("path, category", [
    ("/admin/users", "admin"),
    ("/internal/jobs", "internal"),
    ("/debug/pprof", "debug"),
    ("/actuator/heapdump", "management"),
    ("/api/reports/export", "export"),
    ("/files/site-backup.zip", "export"),
    ("/auth/login", "auth"),
    ("/account/resetPassword", "password-reset"),
    ("/users/reset", "password-reset"),
    ("/api/payments/9/refund", "payment"),
    ("/api/upload", "upload"),
    ("/hooks/webhook/stripe", "payment"),
    ("/webhooks/github", "webhook"),
    ("/graphql", "graphql"),
    ("/admin/login-as/5", "impersonation"),
    ("/api/users/5/impersonate", "impersonation"),
    ("/api/feature-flags", "feature-flags"),
    ("/v3/api-docs", "api-docs"),
])
def test_interesting_routes_by_category(path, category):
    found = EndpointMap.from_observations([BASE + path]).interesting_routes()
    assert len(found) == 1 and isinstance(found[0], InterestingRoute)
    assert category in found[0].categories
    assert len(found[0].reasons) == len(found[0].categories) and 0 < found[0].score <= 99


def test_ordinary_routes_are_not_interesting_and_ranking_is_stable():
    emap = EndpointMap.from_observations([
        BASE + "/products/5", BASE + "/about", BASE + "/cache/reset",
        obs("POST", "/admin/impersonate/7"), BASE + "/graphql", BASE + "/v3/api-docs",
    ])
    found = emap.interesting_routes()
    assert [f.route for f in found] == ["/admin/impersonate/{id}", "/graphql", "/v3/api-docs"]
    assert found[0].categories == ("impersonation", "admin") and found[0].score == 40 + 5 + 5 + 5
    assert "impersonation or act-as function ('impersonate' in path)" in found[0].reasons


# --------------------------------------------------------------------------- id-bearing routes

def test_id_routes_rank_by_distinct_ids_and_sequential_look():
    emap = EndpointMap.from_observations(
        [obs("GET", f"/api/orders/{i}") for i in range(100, 140)]
        + [obs("GET", f"/api/invoices/{i}") for i in (5, 90210, 7777777)]
        + [obs("GET", "/api/teams/" + u) for u in (UUID_A, UUID_B)]
        + [obs("GET", "/api/single/1")]
    )
    found = emap.id_bearing_routes()
    assert all(isinstance(f, IdRoute) for f in found)
    assert [f.route for f in found] == ["/api/orders/{id}", "/api/invoices/{id}", "/api/single/{id}",
                                        "/api/teams/{uuid}"]
    orders = found[0]
    assert orders.distinct_ids == 40 and orders.sequential and orders.slots[0].low == 100
    assert orders.slots[0].high == 139 and orders.slots[0].sample == ("100", "101", "102", "103", "104")
    assert not found[1].sequential and found[1].distinct_ids == 3
    assert "manual authorisation-boundary review" in orders.note and "sequential" in orders.note
    assert [f.score for f in found] == sorted((f.score for f in found), reverse=True)


def test_nested_ids_and_write_methods_raise_the_rank_and_tokens_are_not_sampled():
    emap = EndpointMap.from_observations([
        obs("GET", "/a/1/b/2"), obs("DELETE", "/c/1"), obs("GET", "/d/1"),
        obs("GET", "/t/" + API_KEY), obs("GET", "/m/a.b@example.com"),
    ])
    by_route = {f.route: f for f in emap.id_bearing_routes()}
    assert by_route["/a/{id}/b/{id}"].score > by_route["/d/{id}"].score
    assert by_route["/c/{id}"].score > by_route["/d/{id}"].score
    assert len(by_route["/a/{id}/b/{id}"].slots) == 2
    assert by_route["/t/{token}"].slots[0].sample == () and by_route["/m/{email}"].slots[0].sample == ()
    assert [s.position for s in by_route["/a/{id}/b/{id}"].slots] == [1, 3]


def test_distinct_identifier_counting_is_capped(monkeypatch):
    monkeypatch.setattr(eg, "MAX_VALUES", 10)
    emap = EndpointMap.from_observations([BASE + f"/o/{i}" for i in range(50)])
    slot = emap.id_bearing_routes()[0].slots[0]
    assert slot.distinct == 10 and slot.capped is True
    assert "counting stopped" in emap.id_bearing_routes()[0].note
    assert "(10+ distinct)" in emap.render_tree(HOST)


# --------------------------------------------------------------------------- auth matrix

def test_auth_matrix_classifies_what_was_observed():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/users/1", 200, auth=True), obs("GET", "/api/users/2", 200, auth=False),
        obs("GET", "/api/me", 200, auth=True), obs("GET", "/api/me", 401, auth=False),
        obs("GET", "/api/only", 200, auth=True),
        obs("GET", "/api/anon", 200, auth=False),
        obs("GET", "/api/odd", 403, auth=True), obs("GET", "/api/odd", 403, auth=False),
        obs("POST", "/api/users/1", 200, auth=True),
        obs("GET", "/api/nostatus", None, auth=True), obs("GET", "/api/nostatus", None, auth=False),
        obs("GET", "/api/unflagged", 200),
    ])
    rows = emap.auth_matrix()
    assert all(isinstance(r, AuthRow) for r in rows)
    assert [(r.route, r.method, r.observation) for r in rows] == [
        ("/api/users/{id}", "GET", "success-both"),
        ("/api/odd", "GET", "inconclusive"),
        ("/api/me", "GET", "denied-without"),
        ("/api/nostatus", "GET", "no-status"),
        ("/api/anon", "GET", "without-only"),
        ("/api/only", "GET", "with-only"),
        ("/api/users/{id}", "POST", "with-only"),
    ]
    assert rows[0].with_auth == {"200": 1} and rows[0].without_auth == {"200": 1}
    assert "candidate for manual access-control verification" in rows[0].note
    assert "public by design" in rows[0].note
    assert rows[2].without_auth == {"401": 1}


def test_auth_matrix_is_empty_without_auth_flags_and_ignores_non_boolean_flags():
    emap = EndpointMap.from_observations([
        obs("GET", "/a"), obs("GET", "/a", auth=None), obs("GET", "/a", auth="yes"), obs("GET", "/a", auth=1),
    ])
    assert emap.auth_matrix() == []
    assert not [s for s in emap.to_signals() if s.kind.startswith("endpoint_graph.auth")]


# --------------------------------------------------------------------------- host summary, coverage

def test_host_summary_counts_per_host():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/v1/users/1", source="har"), obs("POST", "/api/v1/users", 201, source="burp"),
        obs("GET", "/admin", 403), "https://cdn.example.com/static/app.js",
    ])
    summaries = emap.host_summary()
    assert [s.host for s in summaries] == ["api.example.com", "cdn.example.com"]
    api = summaries[0]
    assert isinstance(api, HostSummary)
    assert (api.observations, api.routes, api.max_depth, api.id_routes, api.interesting_routes) == (3, 3, 4, 1, 1)
    assert api.methods == {"GET": 2, "POST": 1} and api.status_classes == {"2xx": 2, "4xx": 1}
    assert api.versions == ("v1",) and api.top_level == ("admin", "api") and api.sources == ("burp", "har")
    assert summaries[1].status_classes == {"unknown": 1} and summaries[1].schemes == ("https",)
    assert emap.host_summary("CDN.example.com") == [summaries[1]]
    assert emap.host_summary("https://cdn.example.com/whatever") == [summaries[1]]
    assert emap.host_summary("unknown.test") == []


def test_coverage_marks_tested_routes_in_every_accepted_form():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/users/1"), obs("PUT", "/api/users/1"), obs("DELETE", "/api/users/2", 204),
        obs("GET", "/api/orders/5"), obs("POST", "/api/orders", 201), BASE + "/health",
    ])
    cover = emap.coverage([
        "GET /api/users/{id}",                         # template
        "put /api/users/77",                           # concrete path, any case
        "POST " + BASE + "/api/orders?x=1",            # full URL
        "/health",                                     # bare route covers every method
        "GET /api/nothing/here", "nonsense", 17, None,
    ])
    assert isinstance(cover, Coverage)
    assert (cover.total, cover.tested, cover.percent) == (6, 4, 66.7)
    assert [(i.method, i.route, i.observations) for i in cover.untested] == [
        ("GET", "/api/orders/{id}", 1), ("DELETE", "/api/users/{id}", 1),
    ]
    assert cover.unmatched == ("GET /api/nothing/here", "nonsense", "17", "None")
    assert cover.untested_omitted == 0


def test_coverage_edge_cases():
    emap = EndpointMap.from_observations([BASE + "/a", "https://b.test/a", obs("GET", "/x")])
    empty = emap.coverage(None)
    assert (empty.total, empty.tested, empty.percent) == (3, 0, 0.0)
    assert emap.coverage("GET /a").tested == 2                 # a bare path applies to every host
    assert emap.coverage(["GET https://b.test/a"]).tested == 1
    assert emap.coverage(["POST /x"]).tested == 0              # another method does not cover GET
    assert EndpointMap.from_observations([]).coverage(["GET /a"]).to_dict() == {
        "total": 0, "tested": 0, "percent": 0.0, "untested": [], "untested_omitted": 0, "unmatched": ["GET /a"],
        "truncated": False,
    }


def test_coverage_reports_entries_it_did_not_read(monkeypatch):
    emap = EndpointMap.from_observations([obs("GET", "/a"), obs("GET", "/b"), obs("GET", "/c")])
    monkeypatch.setattr(eg, "MAX_TESTED", 2)
    cover = emap.coverage(["GET /a", "GET /b", "GET /c"])
    assert (cover.tested, cover.truncated) == (2, True)
    monkeypatch.setattr(eg, "MAX_TESTED", 100_000)
    monkeypatch.setattr(eg, "MAX_COVERAGE_WALKS", 0)
    cover = emap.coverage(["GET /a", "GET /b", "GET /c"])
    assert (cover.tested, cover.truncated) == (1, True)
    assert emap.coverage(["GET /a"]).truncated is False


# --------------------------------------------------------------------------- tree, OpenAPI, signals

def test_render_tree_is_an_ascii_tree_of_one_host():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/v2/users"), obs("POST", "/api/v2/users", 201),
        obs("GET", "/api/v2/users/1"), obs("GET", "/api/v2/users/2"), BASE + "/health", BASE + "/",
    ])
    assert emap.render_tree(HOST) == "\n".join([
        "api.example.com  (6 observations, 4 routes)",
        "/  x1",
        "|-- api",
        "|   `-- v2",
        "|       `-- users  [GET POST]  x2",
        "|           `-- {id}  [GET]  x2  (2 distinct)",
        "`-- health  x1",
    ])
    assert emap.render_tree(HOST).isascii()


def test_render_tree_limits_and_unknown_hosts():
    emap = EndpointMap.from_observations(
        [BASE + f"/top{chr(97 + i)}/leaf" for i in range(10)] + [BASE + "/a/b/c/d/e/f"], literal_fold=0,
    )
    limited = emap.render_tree(HOST, max_children=3)
    assert limited.count("\n") == 3 + 3 + 1 + 4 and "`-- ... (8 more)" in limited
    shallow = emap.render_tree(HOST, max_depth=1, max_children=100)
    assert "`-- ... (1 below, raise max_depth)" in shallow and "leaf" not in shallow
    assert emap.render_tree("nope.test") == "nope.test: no observations"
    assert "\x1b" not in emap.render_tree("\x1b[2Jevil\x07") and "\x07" not in emap.render_tree("\x1b[2Jevil\x07")
    assert emap.render_tree(HOST, max_depth="x", max_children=None) == emap.render_tree(HOST)
    assert emap.render_tree(HOST, max_depth=-5, max_children=0).splitlines()[1:] == [   # clamped to 1 and 1
        "|-- a",
        "|   `-- ... (1 below, raise max_depth)",
        "`-- ... (10 more)",
    ]


def test_openapi_stub_is_marked_inferred_and_lists_what_was_observed():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/v2/users/1/orders/10?expand=items", content_type="application/json"),
        obs("DELETE", "/api/v2/users/1/orders/11", 204),
        obs("GET", "/api/v2/teams/" + UUID_A, 404),
        obs("GET", "/invoices/55.pdf"),
        BASE + "/health?verbose=1",
    ])
    doc = emap.to_openapi_stub()
    json.dumps(doc)
    assert doc["openapi"] == "3.0.3" and doc["x-raven-inferred"] is True
    assert "not authoritative" in doc["info"]["description"] and "Inferred" in doc["info"]["title"]
    assert doc["servers"] == [{"url": BASE}]
    assert sorted(doc["paths"]) == [
        "/api/v2/teams/{team_uuid}", "/api/v2/users/{user_id}/orders/{order_id}", "/health",
        "/invoices/{invoice_id}.pdf",
    ]
    orders = doc["paths"]["/api/v2/users/{user_id}/orders/{order_id}"]
    assert orders["x-raven-route"] == "/api/v2/users/{id}/orders/{id}"
    assert orders["parameters"] == [
        {"name": "user_id", "in": "path", "required": True, "schema": {"type": "integer"}},
        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "integer"}},
        {"name": "expand", "in": "query", "required": False, "schema": {"type": "string"}},
    ]
    assert sorted(k for k in orders if k in ("get", "delete", "post")) == ["delete", "get"]
    assert orders["get"]["responses"] == {"200": {"description": "Observed response status"}}
    assert orders["delete"]["x-raven-observations"] == 1 and "204" in orders["delete"]["responses"]
    assert orders["x-raven-content-types"] == ["application/json"]
    team = doc["paths"]["/api/v2/teams/{team_uuid}"]["parameters"][0]
    assert team["schema"] == {"type": "string", "format": "uuid"}
    health = doc["paths"]["/health"]
    assert health["get"]["x-raven-method-assumed"] is True
    assert health["get"]["responses"] == {"default": {"description": "No response status was recorded"}}
    # Every templated name in a path is declared exactly once.
    for path, item in doc["paths"].items():
        declared = [p["name"] for p in item["parameters"] if p["in"] == "path"]
        assert sorted(declared) == sorted(eg.re.findall(r"\{([^}]+)\}", path))
        assert len(set(declared)) == len(declared)


def test_openapi_stub_merges_hosts_and_filters_by_host():
    emap = EndpointMap.from_observations([
        obs("GET", "/api/users/1"), {"method": "POST", "url": "http://b.test/api/users/2", "status": 201},
        {"method": "CONNECT", "url": "http://b.test/tunnel"},
    ])
    doc = emap.to_openapi_stub()
    assert doc["servers"] == [{"url": BASE}, {"url": "http://b.test"}]
    item = doc["paths"]["/api/users/{user_id}"]
    assert item["x-raven-hosts"] == ["api.example.com", "b.test"] and "get" in item and "post" in item
    assert doc["paths"]["/tunnel"]["x-raven-other-methods"] == ["CONNECT"]
    only = emap.to_openapi_stub("b.test")
    assert only["servers"] == [{"url": "http://b.test"}]
    assert "get" not in only["paths"]["/api/users/{user_id}"]
    assert emap.to_openapi_stub("unknown.test")["paths"] == {}


def test_signals_are_review_priorities_with_factual_wording():
    emap = EndpointMap.from_observations(
        [obs("GET", f"/api/v1/users/{i}", 200, auth=bool(i % 2)) for i in range(1, 9)]
        + [obs("GET", "/api/v2/users/1"), obs("POST", "/admin/impersonate", 302), obs("GET", "/api/v1/export"),
           BASE + "/actuator/env"]
    )
    signals = emap.to_signals()
    assert signals and all(isinstance(s, Signal) and s.analyzer == "endpoint_graph" for s in signals)
    kinds = {s.kind for s in signals}
    assert {"endpoint_graph.auth.success-both", "endpoint_graph.id-route", "endpoint_graph.route.impersonation",
            "endpoint_graph.route.management", "endpoint_graph.route.export",
            "endpoint_graph.version.older-only", "endpoint_graph.version.siblings"} <= kinds
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)
    for signal in signals:
        lowered = signal.title.lower()
        assert "vulnerab" not in lowered and "exploit" not in lowered and "missing protection" not in lowered
        assert signal.location.startswith(HOST + "/") and signal.severity in ("info", "low", "medium")
    auth = [s for s in signals if s.kind == "endpoint_graph.auth.success-both"][0]
    assert auth.title.startswith("GET /api/v1/users/{id} returned success with and without credentials")
    assert "candidate for manual access-control verification" in auth.title
    older = [s for s in signals if s.kind == "endpoint_graph.version.older-only"][0]
    assert older.title == "Route observed under v1 but not under v2: /api/{version}/export"


def test_signal_limit():
    emap = EndpointMap.from_observations([BASE + f"/admin/section{chr(97 + i)}/{i}" for i in range(30)], slug_fold=0)
    assert len(emap.to_signals()) == 60
    assert len(emap.to_signals(top=7)) == 7
    assert emap.to_signals(top=0) == [] and emap.to_signals(top=-3) == []
    assert len(emap.to_signals(top="many")) == 60
    assert [s.to_dict() for s in emap.to_signals(top=7)] == [s.to_dict() for s in emap.to_signals()[:7]]
    assert EndpointMap.from_observations([]).to_signals() == []


# --------------------------------------------------------------------------- determinism, bounds, purity

def _mixed_observations():
    items = []
    for i in range(300):
        items.append(obs(("GET", "POST", "PUT", "DELETE")[i % 4], f"/api/v{1 + i % 2}/users/{i % 37}/orders/{i}",
                         (200, 201, 403, 404)[i % 4], auth=bool(i % 3), source="har"))
        items.append(BASE + f"/blog/a-post-about-topic-{i % 9}?utm={i % 5}")
        items.append(f"https://cdn.example.com/static/chunk.{i:08x}ab.js")
        items.append(f"https://shop.example.com/en-US/products/{i % 11}/reviews?page={i}")
    return items


def test_output_is_deterministic_and_independent_of_input_order():
    items = _mixed_observations()
    first = everything(EndpointMap.from_observations(items))
    assert first == everything(EndpointMap.from_observations(items))
    assert first == everything(EndpointMap.from_observations(items[::-1]))
    assert first == everything(EndpointMap.from_observations(items[150:] + items[:150]))


def test_every_result_serialises_to_plain_json_types():
    emap = EndpointMap.from_observations(_mixed_observations())
    data = json.loads(everything(emap))
    assert data["map"]["analyzer"] == "endpoint_graph"
    assert data["map"]["stats"]["routes"] == len(data["map"]["routes"]) > 0
    assert data["resources"] and data["versions"] and data["ids"] and data["auth"] and data["hosts"]
    assert isinstance(data["ids"][0]["slots"][0], dict) and isinstance(data["map"]["routes"][0]["kinds"], list)


def test_public_names_are_exported():
    for name in eg.__all__:
        assert hasattr(eg, name), name
    assert set(eg._CATEGORY) == set(eg.INTEREST_CATEGORIES) == set(eg._CATEGORY_WORDS)
    assert set(eg._PLACEHOLDER) <= set(eg.SEGMENT_KINDS)


def test_performance_guard_100k_urls():
    resources = ["users", "orders", "items", "invoices", "teams", "projects", "files", "comments"]
    urls = []
    for i in range(100_000):
        name = resources[i % 8]
        shape = i % 6
        if shape == 0:
            urls.append(f"https://api.example.com/api/v{1 + i % 3}/{name}/{i}/{resources[(i // 8) % 8]}/{i % 997}?page={i}")
        elif shape == 1:
            urls.append(f"https://api.example.com/api/v2/{name}/{i:08x}-1111-2222-3333-{i:012x}")
        elif shape == 2:
            urls.append(f"https://shop.example.com/en-US/products/item-name-{i}/reviews")
        elif shape == 3:
            urls.append(f"https://cdn.example.com/static/js/chunk.{i:08x}ab.js")
        elif shape == 4:
            urls.append(f"https://api.example.com/api/v1/{name}/{i}?token=abc{i}DEF{i}ghiJKL{i}&x=1")
        else:
            urls.append(f"https://h{i % 50}.example.com/blog/2024-01-{1 + i % 28:02d}/post-{i}")
    start = time.perf_counter()
    emap = EndpointMap.from_observations(urls)
    routes = emap.routes()
    elapsed = time.perf_counter() - start
    assert emap.stats.accepted == 100_000 and 0 < len(routes) < 1_000
    assert elapsed < 3.0, f"100k URLs took {elapsed:.2f}s"
    start = time.perf_counter()
    emap.to_signals()
    emap.resources()
    emap.to_openapi_stub()
    assert time.perf_counter() - start < 2.0


def test_hostile_megabyte_inputs_finish_quickly():
    start = time.perf_counter()
    hostile = [
        "https://x.test/" + "a" * 1_000_000,
        "https://x.test/" + "/" * 8_000,
        "https://x.test/" + "a/" * 4_000,
        "https://x.test/?" + "&" * 8_000,
        "https://x.test/?" + "=&" * 4_000,
        "https://x.test/" + "%" * 8_000,
        "https://x.test/" + ("a" * 30 + "-") * 250,
        "https://x.test/" + "eyJ" + "a." * 3_000,
        "https://x.test/" + "1" * 8_000,
        "https://x.test/" + "@" * 4_000 + ".a" * 2_000,
        "https://" + "a." * 4_000 + "test/",
        "https://x.test/" + ";a=b" * 2_000,
        b"\xff" * 1_000_000,
        {"url": "https://x.test/ok", "method": "G" * 1_000_000, "status": "9" * 1_000_000,
         "content_type": "a/" * 500_000, "source": "\x1b]0;" * 250_000},
    ] * 20
    emap = EndpointMap.from_observations(hostile)
    text = everything(emap)
    assert time.perf_counter() - start < 2.0
    assert emap.stats.observations == len(hostile)
    assert emap.stats.oversized >= 40 and "\x1b" not in text
    assert one(emap, "/ok", "x.test").methods == {"OTHER": 20}


def test_node_and_observation_caps_are_reported(monkeypatch):
    monkeypatch.setattr(eg, "MAX_NODES", 5)
    emap = EndpointMap.from_observations([BASE + f"/a/b/c{i}x" for i in range(10)], slug_fold=0)
    assert emap.stats.capacity_dropped == 7 and emap.stats.accepted == 3
    monkeypatch.setattr(eg, "MAX_NODES", 300_000)
    monkeypatch.setattr(eg, "MAX_OBSERVATIONS", 4)
    emap = EndpointMap.from_observations(BASE + f"/n/{i}" for i in range(100))
    assert emap.stats.truncated is True and emap.stats.observations == 4 and emap.stats.accepted == 4
    monkeypatch.setattr(eg, "MAX_OBSERVATIONS", 200_000)
    monkeypatch.setattr(eg, "MAX_HOSTS", 2)
    emap = EndpointMap.from_observations([f"https://h{i}.test/" for i in range(5)])
    assert emap.hosts() == ["h0.test", "h1.test"] and emap.stats.capacity_dropped == 3


def test_module_is_offline(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    emap = EndpointMap.from_observations(_mixed_observations(), scope=Scope(["*.example.com"], [], [443]))
    assert emap.stats.accepted == 1200 and everything(emap)
