"""Program-scope importer: strict proposals from published bug-bounty scopes."""
import json
import time

import pytest

from raven.importers import ImportError_
from raven.importers.scope_import import (
    DEFAULT_PORTS,
    MAX_ENTRIES,
    MAX_SCOPE_CHARS,
    ScopeProposal,
    diff_scope,
    parse_bugcrowd_json,
    parse_hackerone_csv,
    parse_hackerone_json,
    parse_intigriti_json,
    parse_plain_text,
    parse_scope,
    parse_yeswehack_json,
)
from raven.scope import Scope, rule

PUBLIC_IP = "93.184.216.34"

H1_CSV = (
    "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\n"
    "*.example.com,WILDCARD,Use the X-Test header,true,true,critical\n"
    "https://api.example.com/,URL,,true,true,high\n"
    "blog.example.com,URL,Hosted by a vendor,false,false,none\n"
    "status.example.com,URL,,false,true,medium\n"
    "com.example.app,GOOGLE_PLAY_APP_ID,,true,true,critical\n"
    "https://github.com/example/sdk,SOURCE_CODE,,true,true,high\n"
    "198.51.100.0/24,CIDR,,true,true,high\n"
)


def text_of(proposal):
    return json.dumps(proposal.to_dict(), ensure_ascii=False)


def reasons(proposal):
    return {r["entry"]: r["reason"] for r in proposal.rejected}


# ---- normalisation -----------------------------------------------------------

def test_plain_hosts_become_includes_with_default_ports():
    p = parse_plain_text("example.com\napi.example.com\n")
    assert p.include == ["example.com", "api.example.com"]
    assert p.exclude == [] and p.ports == list(DEFAULT_PORTS) == [80, 443]
    assert p.source == "text" and p.warnings == [] and p.rejected == []


def test_scheme_and_trivial_path_are_stripped_without_warning():
    p = parse_plain_text("https://www.example.com/\nHTTP://API.Example.com\nexample.org/*\n")
    assert p.include == ["www.example.com", "api.example.com", "example.org"]
    assert p.warnings == []


def test_path_restriction_is_kept_as_host_with_a_clear_warning():
    p = parse_plain_text("example.com/app/*\n")
    assert p.include == ["example.com"]
    assert len(p.warnings) == 1
    assert "Path restriction lost" in p.warnings[0] and "/app/*" in p.warnings[0]
    assert "whole host example.com" in p.warnings[0]


def test_query_only_restriction_also_warns():
    p = parse_plain_text("https://example.com?tenant=acme\n")
    assert p.include == ["example.com"]
    assert any("Path restriction lost" in w for w in p.warnings)


def test_explicit_port_alone_replaces_the_defaults():
    p = parse_plain_text("https://api.example.com:8443\n")
    assert p.include == ["api.example.com"] and p.ports == [8443]
    assert not any("ports apply" in w for w in p.warnings)


def test_explicit_port_next_to_default_hosts_warns_that_ports_are_global():
    p = parse_plain_text("www.example.com\napi.example.com:8443\n")
    assert p.ports == [80, 443, 8443]
    assert any("Port 8443 was published only for api.example.com" in w for w in p.warnings)


def test_ports_directive_gives_the_ports():
    p = parse_plain_text("ports: 443, 8443\nexample.com\n")
    assert p.ports == [443, 8443]
    bad = parse_plain_text("ports: 80-90, 70000\nexample.com\n")
    assert bad.ports == [80, 443] and len(bad.rejected) == 2


def test_wildcard_rule_is_kept_and_apex_is_not_added():
    p = parse_plain_text("*.example.com\n")
    assert p.include == ["*.example.com"]
    scope = p.to_scope()
    assert scope.allows_host("a.example.com") and not scope.allows_host("example.com")
    assert any("apex is not included" in n for n in p.notes)


@pytest.mark.parametrize("entry, fragment", [
    ("*-dev.example.com", "partial-label wildcard"),
    ("api*.example.com", "partial-label wildcard"),
    ("example.*", "top-level label"),
    ("*.example.*", "top-level label"),
    ("a.*.example.com", "leading '*.' label"),
    ("*.*.example.com", "more than one wildcard"),
    ("*.com", "bare TLD wildcard"),
    ("*", "every host"),
    ("^.*\\.example\\.com$", "regular expressions"),
    ("(dev|stage).example.com", "regular expressions"),
    ("{tenant}.example.com", "placeholders"),
    ("example.com:*", "port wildcard"),
    ("example.com:8000-9000", "port ranges"),
    ("example.com:99999", "outside 1-65535"),
    ("ftp://files.example.com", "not a web scheme"),
    ("exa%6dple.com", "percent-encoded"),
    ("_dmarc.example.com", "not a valid hostname"),
    ("1.2.3", "not a valid IP address or hostname"),
])
def test_inexpressible_patterns_are_rejected_never_approximated(entry, fragment):
    p = parse_plain_text(entry + "\n")
    assert p.include == [] and p.exclude == []
    assert len(p.rejected) == 1 and fragment in p.rejected[0]["reason"]
    with pytest.raises(ValueError):
        p.to_scope()


@pytest.mark.parametrize("entry", [
    "*.co.uk", "*.com.au", "*.github.io", "*.herokuapp.com", "*.amazonaws.com",
    "*.s3.amazonaws.com", "*.eu-west-1.elb.amazonaws.com", "*.cloudfront.net",
    "*.blob.core.windows.net", "*.azurewebsites.net",
])
def test_wildcards_on_public_suffix_like_bases_are_rejected(entry):
    p = parse_plain_text(entry + "\n")
    assert p.include == []
    assert "shared or public suffix" in p.rejected[0]["reason"]


def test_plain_host_on_a_shared_suffix_is_still_an_exact_rule():
    p = parse_plain_text("acme.github.io\nacme.co.uk\nco.uk\n")
    assert p.include == ["acme.github.io", "acme.co.uk"]
    assert "registry suffix" in reasons(p)["co.uk"]


@pytest.mark.parametrize("entry", [
    "198.51.100.0/24", "93.184.216.0/24", "1.2.3.4-1.2.3.9", "1.2.3.4-9", "1.2.3.*", "2001:db8::/32",
])
def test_ip_ranges_are_rejected_and_recorded_as_non_web_assets(entry):
    p = parse_plain_text(entry + "\n")
    assert p.include == []
    assert "IP ranges" in p.rejected[0]["reason"]
    assert p.non_web_assets == [{
        "type": "cidr", "identifier": entry, "in_scope": True,
        "note": "IP ranges cannot be expressed as RAVEN host rules",
    }]


def test_single_public_ip_and_host_prefix_are_accepted():
    p = parse_plain_text(PUBLIC_IP + "\n" + PUBLIC_IP + "/32\nhttps://" + PUBLIC_IP + ":8443/\n")
    assert p.include == [PUBLIC_IP]
    assert p.ports == [80, 443, 8443]


@pytest.mark.parametrize("entry", [
    "127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "0.0.0.0", "[::1]",
    "http://[::ffff:127.0.0.1]/", "224.0.0.1",
])
def test_non_public_addresses_are_rejected(entry):
    p = parse_plain_text(entry + "\n")
    assert p.include == []
    assert "non-public address" in p.rejected[0]["reason"]


@pytest.mark.parametrize("entry", [
    "http://localhost:8080", "http://intranet/", "db.internal", "printer.local",
    "foo.localhost", "app.test", "*.internal", "2130706433.com.", "127.1",
])
def test_reserved_and_single_label_names_never_become_rules(entry):
    p = parse_plain_text(entry + "\n")
    if entry == "2130706433.com.":
        assert p.include == ["2130706433.com"]      # an ordinary name, not an address
    else:
        assert p.include == [] and len(p.rejected) == 1


def test_credential_bearing_url_is_rejected_and_redacted():
    secret = "S3cr" + "etPassw0rd"
    p = parse_plain_text("https://admin:" + secret + "@example.com/\n")
    assert p.include == []
    assert "never imported" in p.rejected[0]["reason"]
    assert secret not in text_of(p) and "[redacted]" in p.rejected[0]["entry"]


def test_idn_is_converted_through_raven_scope_rule_with_a_warning():
    p = parse_plain_text("bücher.example\n*.bücher.example\n")
    assert p.include == [rule("bücher.example"), "*." + rule("bücher.example")]
    assert p.include[0] == "xn--bcher-kva.example"
    assert any("internationalised" in w for w in p.warnings)


def test_fullwidth_dots_cannot_smuggle_a_public_suffix_wildcard():
    p = parse_plain_text("*.co．uk\n*。com\n")
    assert p.include == [] and len(p.rejected) == 2


def test_duplicates_case_and_trailing_dot_collapse():
    p = parse_plain_text("Example.com\nexample.com.\nhttps://EXAMPLE.com/\n!x.example.com\nout: X.example.com\n")
    assert p.include == ["example.com"] and p.exclude == ["x.example.com"]


def test_exclude_that_matches_no_include_is_kept():
    p = parse_plain_text("example.com\nout: other.example.org\nout: *.vendor.example\n")
    assert p.exclude == ["other.example.org", "*.vendor.example"]
    assert p.to_scope().exclude == ["other.example.org", "*.vendor.example"]


def test_exclude_with_path_or_port_excludes_the_whole_host_and_warns():
    p = parse_plain_text("*.example.com\nout: www.example.com/blog/*\nout: api.example.com:8080\n")
    assert p.exclude == ["www.example.com", "api.example.com"]
    assert p.ports == [80, 443]
    assert sum("Broader exclusion" in w for w in p.warnings) == 2


def test_unenforceable_exclusion_is_called_out():
    p = parse_plain_text("*.example.com\nout: *-dev.example.com\n")
    assert p.exclude == []
    assert any(w.startswith("Not enforced") and "*-dev.example.com" in w for w in p.warnings)


def test_include_shadowed_by_exclude_is_flagged():
    p = parse_plain_text("api.dev.example.com\nexample.org\nout: *.example.com\nout: example.org\n")
    assert sum("exclusions win" in w for w in p.warnings) == 2
    scope = p.to_scope()
    assert not scope.allows_host("api.dev.example.com") and not scope.allows_host("example.org")


def test_store_and_repository_urls_are_assets_never_host_rules():
    p = parse_plain_text(
        "https://play.google.com/store/apps/details?id=com.example.app\n"
        "https://apps.apple.com/us/app/example/id123456789\n"
        "github.com/example/sdk\n"
    )
    assert p.include == []
    assert [a["type"] for a in p.non_web_assets] == ["mobile", "mobile", "source_code"]
    assert all(a["in_scope"] is True for a in p.non_web_assets)


def test_reverse_dns_package_id_is_ambiguous_not_a_host():
    p = parse_plain_text("com.example.app\n")
    assert p.include == []
    assert "package identifier" in p.rejected[0]["reason"]
    assert any(w.startswith("Needs a decision") for w in p.warnings)


def test_every_accepted_rule_round_trips_and_builds_a_scope():
    p = parse_plain_text(
        "*.Example.com\nhttps://shop.example.com:8443/cart\n" + PUBLIC_IP + "\n"
        "bücher.example\nout: Legacy.example.com.\n"
    )
    for value in p.include + p.exclude:
        assert rule(value) == value
    scope = p.to_scope()
    assert isinstance(scope, Scope)
    assert scope.include == p.include and scope.exclude == p.exclude and scope.ports == p.ports
    assert scope.allows_url("https://shop.example.com:8443/cart")
    assert not scope.allows_host("legacy.example.com")


def test_to_scope_raises_without_an_include_rule():
    p = parse_plain_text("out: blog.example.com\n")
    assert p.exclude == ["blog.example.com"]
    assert any("No include rule" in w for w in p.warnings)
    with pytest.raises(ValueError):
        p.to_scope()
    with pytest.raises(ValueError):
        ScopeProposal().to_scope()


# ---- plain text grammar --------------------------------------------------------

def test_prefixes_set_the_direction_of_one_line():
    p = parse_plain_text(
        "in: a.example.com\nout: b.example.com\n!c.example.com\n-d.example.com\n"
        "exclude: e.example.com, f.example.com\n+g.example.com\nh.example.com\n"
    )
    assert p.include == ["a.example.com", "g.example.com", "h.example.com"]
    assert p.exclude == ["b.example.com", "c.example.com", "d.example.com",
                         "e.example.com", "f.example.com"]


def test_headings_switch_mode():
    p = parse_plain_text(
        "In scope\na.example.com\nOut of scope\nb.example.com\nIn-Scope:\nc.example.com\n"
        "Out-of-scope targets:\nd.example.com\n"
    )
    assert p.include == ["a.example.com", "c.example.com"]
    assert p.exclude == ["b.example.com", "d.example.com"]


def test_markdown_headings_bullets_links_and_code_are_tolerated():
    p = parse_plain_text(
        "## In scope\n"
        "- `*.example.com`\n"
        "- **api.example.com**\n"
        "- [app.example.com](https://app.example.com/)\n"
        "1. [The shop](https://shop.example.com)\n"
        "* *.cdn.example.com\n"
        "### Out of scope\n"
        "- blog.example.com\n"
    )
    assert p.include == ["*.example.com", "api.example.com", "app.example.com",
                         "shop.example.com", "*.cdn.example.com"]
    assert p.exclude == ["blog.example.com"]
    assert p.rejected == []


def test_comments_are_ignored():
    p = parse_plain_text(
        "# production\nexample.com   # main site\n#api.example.com\n\n# staging hosts\nstg.example.com\n"
    )
    assert p.include == ["example.com", "stg.example.com"] and p.warnings == []


def test_hash_heading_out_of_scope_is_a_heading_not_a_comment():
    p = parse_plain_text("a.example.com\n# Out of scope\nb.example.com\n")
    assert p.include == ["a.example.com"] and p.exclude == ["b.example.com"]


def test_trailing_comment_that_reads_like_an_exclusion_is_ambiguous():
    p = parse_plain_text("admin.example.com  # out of scope\nexample.com\n")
    assert p.include == ["example.com"] and p.exclude == []
    assert "trailing comment" in p.rejected[0]["reason"]


def test_dash_space_is_ambiguous_when_other_entries_are_not_bulleted():
    p = parse_plain_text("example.com\n- admin.example.com\n")
    assert p.include == ["example.com"] and p.exclude == []
    assert "bullet or an exclusion" in p.rejected[0]["reason"]
    assert any("admin.example.com" in w for w in p.warnings)


def test_dash_bullets_are_judged_per_heading_section():
    p = parse_plain_text(
        "In scope\n- a.example.com\n- b.example.com\n"
        "Out of scope\nc.example.com\n- d.example.com\n"
        "In scope\ne.example.com\n- f.example.com\n"
    )
    assert p.include == ["a.example.com", "b.example.com", "e.example.com"]
    # Under an out-of-scope heading both readings of "- host" exclude it.
    assert p.exclude == ["c.example.com", "d.example.com"]
    assert [r["entry"] for r in p.rejected] == ["- f.example.com"]


def test_bare_prefix_word_with_colon_is_a_heading():
    p = parse_plain_text("Out of scope:\na.example.com\nScope:\nb.example.com\nexclude:\nc.example.com\n")
    assert p.include == ["b.example.com"] and p.exclude == ["a.example.com", "c.example.com"]


def test_host_mixed_with_free_text_is_never_included():
    p = parse_plain_text("example.com (production only)\nSee docs.example.com for details\n")
    assert p.include == []
    assert len(p.rejected) == 2 and len(p.warnings) == 3
    assert all("free text" in r["reason"] for r in p.rejected)


def test_out_of_scope_free_text_still_excludes_named_hosts():
    p = parse_plain_text("example.com\nOut of scope\nAnything on blog.example.com is hosted by a vendor\n")
    assert p.exclude == ["blog.example.com"]
    assert any("taken from free text" in w for w in p.warnings)


def test_unknown_heading_makes_entries_ambiguous():
    p = parse_plain_text("## In scope\n- a.example.com\n## Rewards\n- b.example.com\nFuture scope:\nc.example.com\n")
    assert p.include == ["a.example.com"]
    assert [r["entry"] for r in p.rejected] == ["- b.example.com", "c.example.com"]
    assert p.rejected[0]["reason"].endswith("listed after 'Rewards'")
    assert p.rejected[1]["reason"].endswith("listed after 'Future scope'")


def test_heading_with_exclusion_wording_switches_to_out():
    p = parse_plain_text("In scope:\na.example.com\nThird-party services (do not test):\ncdn.vendor.example\n")
    assert p.include == ["a.example.com"] and p.exclude == ["cdn.vendor.example"]


def test_prose_sentence_does_not_flip_the_mode():
    p = parse_plain_text("In scope\nPlease do not use automated scanners on these assets.\nexample.com\n")
    assert p.include == ["example.com"] and p.exclude == []


def test_sentence_about_exclusions_puts_the_following_entries_in_doubt():
    p = parse_plain_text(
        "a.example.com\nThe following domains are out of scope.\nb.example.com\n"
        "in: c.example.com\nIn scope\nd.example.com\n"
    )
    assert p.include == ["a.example.com", "c.example.com", "d.example.com"]
    assert p.exclude == []
    assert [r["entry"] for r in p.rejected] == ["b.example.com"]
    assert any(w.startswith("Needs a decision") for w in p.warnings)


def test_host_line_that_reads_like_an_exclusion_heading_casts_doubt_on_what_follows():
    p = parse_plain_text(
        "a.example.com\nHosts such as blog.example.com are out of scope:\nadmin.example.com\n"
    )
    assert p.include == ["a.example.com"] and p.exclude == []
    assert [r["entry"] for r in p.rejected] == [
        "Hosts such as blog.example.com are out of scope:", "admin.example.com"]


def test_asset_kind_subheading_does_not_reopen_an_out_of_scope_section():
    p = parse_plain_text(
        "Out of scope\nDomains:\nblog.example.com\nScope exclusions\nold.example.com\n"
        "## Targets\nvendor.example.com\nIn scope\nWeb applications:\napp.example.com\n"
    )
    assert p.include == ["app.example.com"]
    assert p.exclude == ["blog.example.com", "old.example.com", "vendor.example.com"]


def test_markdown_table_with_scope_column():
    p = parse_plain_text(
        "| Asset | Type | In scope |\n|---|:---:|---|\n"
        "| `*.example.com` | web | Yes |\n| blog.example.com | web | No |\n| x.example.com | web | maybe |\n"
    )
    assert p.include == ["*.example.com"] and p.exclude == ["blog.example.com"]
    assert "scope column" in p.rejected[0]["reason"]
    assert "*.example.com: web" in p.notes


def test_table_without_scope_column_uses_markers_and_the_current_mode():
    p = parse_plain_text(
        "Out of scope\n| old.example.com | legacy |\n"
        "In scope\n| a.example.com | Critical |\n| b.example.com | Out of scope |\n"
        "| c.example.com | yes | no |\n| d.example.com | e.example.com |\n"
    )
    assert p.include == ["a.example.com"]
    assert p.exclude == ["old.example.com", "b.example.com"]
    assert len(p.rejected) == 2


# ---- HackerOne -------------------------------------------------------------------

def test_hackerone_csv_export():
    p = parse_hackerone_csv(H1_CSV)
    assert p.source == "hackerone-csv"
    assert p.include == ["*.example.com", "api.example.com", "status.example.com"]
    assert p.exclude == ["blog.example.com"]
    assert p.ports == [80, 443]
    types = {a["identifier"]: (a["type"], a["in_scope"]) for a in p.non_web_assets}
    assert types == {
        "com.example.app": ("mobile", True),
        "https://github.com/example/sdk": ("source_code", True),
        "198.51.100.0/24": ("cidr", True),
    }
    assert "198.51.100.0/24" in reasons(p)


def test_hackerone_csv_keeps_instructions_and_limits_as_notes():
    p = parse_hackerone_csv(H1_CSV)
    assert "*.example.com: instruction: Use the X-Test header" in p.notes
    assert "*.example.com: max severity critical" in p.notes
    assert "status.example.com: in scope but not eligible for bounty" in p.notes
    assert any("carry instructions" in w for w in p.warnings)


def test_hackerone_csv_unreadable_submission_flag_is_ambiguous():
    p = parse_hackerone_csv(
        "identifier,asset_type,eligible_for_submission\n"
        "a.example.com,URL,\nb.example.com,URL,maybe\nc.example.com,URL,TRUE\n"
    )
    assert p.include == ["c.example.com"]
    assert [r["entry"] for r in p.rejected] == ["a.example.com", "b.example.com"]
    assert sum(w.startswith("Needs a decision") for w in p.warnings) == 2


def test_hackerone_csv_without_submission_column_includes_nothing():
    p = parse_hackerone_csv("identifier,asset_type\nexample.com,URL\n")
    assert p.include == [] and p.exclude == []
    assert any("no eligible_for_submission column" in w for w in p.warnings)


def test_hackerone_csv_without_identifier_column_is_an_import_error():
    with pytest.raises(ImportError_):
        parse_hackerone_csv("name,kind\nexample.com,URL\n")
    with pytest.raises(ImportError_):
        parse_hackerone_csv("")


def test_hackerone_csv_semicolon_delimiter_bom_and_quoted_multiline_instruction():
    p = parse_hackerone_csv(
        "﻿identifier;asset_type;instruction;eligible_for_submission\n"
        "example.com;URL;\"line one\nline two\";true\n"
    )
    assert p.include == ["example.com"]
    assert "example.com: instruction: line one line two" in p.notes


def test_hackerone_csv_oversized_field_stops_cleanly():
    p = parse_hackerone_csv(
        "identifier,asset_type,instruction,eligible_for_submission\n"
        "a.example.com,URL,,true\n"
        "b.example.com,URL," + "x" * 200_000 + ",true\n"
        "c.example.com,URL,,true\n"
    )
    assert p.include == ["a.example.com"]
    assert any("could not be read past row" in w for w in p.warnings)


def test_hackerone_csv_free_text_and_unknown_types_are_left_out():
    p = parse_hackerone_csv(
        "identifier,asset_type,eligible_for_submission\n"
        "Any other example.com asset,URL,true\n"
        "portal.example.com,OTHER,true\n"
        "vault.example.com,QUANTUM,true\n"
    )
    assert p.include == []
    assert [a["type"] for a in p.non_web_assets] == ["other", "other"]
    assert sum("was not imported as a host rule" in w for w in p.warnings) == 2


def test_hackerone_json_structured_scopes_list():
    doc = {"structured_scopes": [
        {"asset_identifier": "*.example.com", "asset_type": "WILDCARD",
         "eligible_for_submission": True, "eligible_for_bounty": True, "max_severity": "critical"},
        {"asset_identifier": "legacy.example.com", "asset_type": "URL", "eligible_for_submission": False},
        {"asset_identifier": "old.example.com", "asset_type": "URL",
         "eligible_for_submission": True, "archived_at": "2024-01-01T00:00:00Z"},
        {"asset_identifier": "123456789", "asset_type": "APPLE_STORE_APP_ID", "eligible_for_submission": True},
    ]}
    p = parse_hackerone_json(json.dumps(doc))
    assert p.source == "hackerone-json"
    assert p.include == ["*.example.com"] and p.exclude == ["legacy.example.com"]
    assert "archived" in reasons(p)["old.example.com"]
    assert p.non_web_assets[0]["type"] == "mobile"


def test_hackerone_json_relationships_and_jsonapi_forms():
    item = {"id": "1", "type": "structured-scope", "attributes": {
        "asset_identifier": "api.example.com", "asset_type": "URL", "eligible_for_submission": True}}
    program = {"data": {"type": "program", "relationships": {"structured_scopes": {"data": [item]}}}}
    listing = {"data": [item], "links": {}}
    edges = {"team": {"structured_scopes": {"edges": [{"node": item["attributes"]}]}}}
    for doc in (program, listing, edges, [item]):
        assert parse_hackerone_json(doc).include == ["api.example.com"]


def test_hackerone_json_hostile_shapes_do_not_crash():
    p = parse_hackerone_json({"structured_scopes": [
        None, 7, "x", [], {"asset_identifier": 5, "asset_type": "URL", "eligible_for_submission": True},
        {"asset_identifier": ["a.example.com"], "eligible_for_submission": True},
        {"asset_identifier": "ok.example.com", "asset_type": {"x": 1}, "eligible_for_submission": "yes"},
    ]})
    assert p.include == ["ok.example.com"]
    assert len(p.rejected) >= 5
    with pytest.raises(ImportError_):
        parse_hackerone_json({"nothing": 1})
    with pytest.raises(ImportError_):
        parse_hackerone_json("{not json")
    with pytest.raises(ImportError_):
        parse_hackerone_json(42)


# ---- Bugcrowd ----------------------------------------------------------------------

def test_bugcrowd_target_groups():
    doc = {"target_groups": [
        {"name": "Web", "in_scope": True, "targets": [
            {"name": "Main site", "uri": "https://www.example.com", "category": "website"},
            {"name": "*.api.example.com", "uri": "", "category": "api"},
            {"name": "Example for Android", "uri": "com.example.app", "category": "android"},
        ]},
        {"name": "Excluded", "in_scope": False, "targets": [
            {"name": "blog.example.com", "uri": "https://blog.example.com/", "category": "website"},
        ]},
    ]}
    p = parse_bugcrowd_json(doc)
    assert p.source == "bugcrowd-json"
    assert p.include == ["www.example.com", "*.api.example.com"]
    assert p.exclude == ["blog.example.com"]
    assert p.non_web_assets == [{"type": "mobile", "identifier": "com.example.app",
                                 "in_scope": True, "note": "Bugcrowd category android"}]


def test_bugcrowd_group_without_flag_is_ambiguous():
    p = parse_bugcrowd_json({"target_groups": [
        {"name": "Mystery", "targets": [{"name": "a.example.com", "uri": "a.example.com", "category": "website"}]},
        {"name": "Odd", "in_scope": "perhaps", "targets": [{"name": "b.example.com", "category": "website"}]},
    ]})
    assert p.include == [] and p.exclude == []
    assert len(p.rejected) == 2 and all("in-scope status" in r["reason"] for r in p.rejected)


def test_bugcrowd_name_and_uri_disagreement_takes_the_narrower_or_neither():
    p = parse_bugcrowd_json({"target_groups": [{"in_scope": True, "targets": [
        {"name": "*.example.com", "uri": "https://www.example.com", "category": "website"},
        {"name": "one.example.org", "uri": "https://two.example.org", "category": "website"},
    ]}]})
    assert p.include == ["www.example.com"]
    assert any("only the narrower www.example.com" in w for w in p.warnings)
    assert "different hosts" in p.rejected[0]["reason"]


def test_bugcrowd_camel_case_and_jsonapi_included_targets():
    camel = {"data": {"scope": [{"name": "g", "inScope": True, "targets": [
        {"name": "app.example.com", "uri": "https://app.example.com", "category": "website"}]}]}}
    assert parse_bugcrowd_json(camel).include == ["app.example.com"]
    jsonapi = {
        "data": [{"type": "target_group", "id": "g1", "attributes": {"name": "g", "in_scope": True},
                  "relationships": {"targets": {"data": [{"type": "target", "id": "t1"}]}}}],
        "included": [{"type": "target", "id": "t1", "attributes": {
            "name": "api.example.com", "uri": "https://api.example.com", "category": "api"}}],
    }
    assert parse_bugcrowd_json(jsonapi).include == ["api.example.com"]
    assert parse_scope(jsonapi).source == "bugcrowd-json"


# ---- Intigriti ---------------------------------------------------------------------

def test_intigriti_domains_with_tiers():
    doc = {"domains": [
        {"endpoint": "*.example.com", "type": {"id": 7, "value": "Wildcard"}, "tier": {"id": 4, "value": "Tier 1"}},
        {"endpoint": "https://app.example.com/", "type": {"id": 1, "value": "Url"},
         "tier": {"id": 2, "value": "Tier 3"}, "description": "Main application"},
        {"endpoint": "docs.example.com", "type": "url", "tier": "No Bounty"},
        {"endpoint": "shop.example.com", "type": {"id": 1, "value": "Url"}, "tier": {"id": 5, "value": "Out Of Scope"}},
        {"endpoint": "com.example.ios", "type": {"id": 3, "value": "iOS"}, "tier": {"id": 3, "value": "Tier 2"}},
    ]}
    p = parse_intigriti_json(json.dumps(doc))
    assert p.source == "intigriti-json"
    assert p.include == ["*.example.com", "app.example.com", "docs.example.com"]
    assert p.exclude == ["shop.example.com"]
    assert p.non_web_assets[0]["type"] == "mobile"
    assert "docs.example.com: no bounty tier" in p.notes
    assert "app.example.com/: instruction: Main application" not in p.notes
    assert "https://app.example.com/: instruction: Main application" in p.notes


def test_intigriti_numeric_tier_without_label_is_not_trusted():
    p = parse_intigriti_json({"domains": {"content": [
        {"endpoint": "a.example.com", "type": 1, "bountyTierId": 4},
        {"endpoint": "b.example.com", "type": 1, "bountyTierId": 5},
        {"endpoint": "c.example.com", "type": 1},
        {"endpoint": "d.example.com", "type": 1, "tier": "Platinum"},
    ]}})
    assert p.include == [] and p.exclude == ["b.example.com"]
    assert "numeric id" in reasons(p)["a.example.com"]
    assert "missing or unknown" in reasons(p)["c.example.com"]
    assert len(p.rejected) == 3


def test_intigriti_versions_use_the_newest_or_nothing():
    old = {"createdAt": 100, "content": [{"endpoint": "old.example.com", "type": "url", "tier": "Tier 1"}]}
    new = {"createdAt": 200, "content": [{"endpoint": "new.example.com", "type": "url", "tier": "Tier 1"}]}
    p = parse_intigriti_json({"domains": [old, new]})
    assert p.include == ["new.example.com"]
    assert any("newest by createdAt" in w for w in p.warnings)
    for stamps in ((None, None), ("2024-1-5", "2023-12-01T00:00:00Z"), (float("nan"), float("nan")), (7, 7)):
        unclear = parse_intigriti_json({"domains": [dict(old, createdAt=stamps[0]), dict(new, createdAt=stamps[1])]})
        assert unclear.include == [] and any("cannot be identified" in w for w in unclear.warnings)
    dated = parse_intigriti_json({"domains": [dict(new, createdAt="2024-05-01T10:00:00Z"),
                                              dict(old, createdAt="2023-05-01T10:00:00Z")]})
    assert dated.include == ["new.example.com"]


# ---- YesWeHack ---------------------------------------------------------------------

def test_yeswehack_scopes_and_out_of_scope():
    doc = {"title": "Example", "scopes": [
        {"scope": "https://www.example.com", "scope_type": "web-application", "asset_value": "CRITICAL"},
        {"scope": "*.api.example.com", "scope_type": "api"},
        {"scope": "https://play.google.com/store/apps/details?id=com.example", "scope_type": "mobile-application-android"},
        {"scope": "www.example.org (production)", "scope_type": "web-application"},
    ], "out_of_scope": ["blog.example.com", "Self-XSS", "Everything under *.corp.example.com is excluded"]}
    p = parse_yeswehack_json(doc)
    assert p.source == "yeswehack-json"
    assert p.include == ["www.example.com", "*.api.example.com"]
    assert p.exclude == ["blog.example.com", "*.corp.example.com"]
    assert p.non_web_assets[0]["type"] == "mobile"
    assert "Out of scope: Self-XSS" in p.notes
    assert "https://www.example.com: asset value CRITICAL" in p.notes
    assert "free text" in reasons(p)["www.example.org (production)"]


# ---- auto-detection ------------------------------------------------------------------

def test_parse_scope_detects_each_format():
    assert parse_scope(H1_CSV).source == "hackerone-csv"
    assert parse_scope({"structured_scopes": []}).source == "hackerone-json"
    assert parse_scope('{"program": {"target_groups": []}}').source == "bugcrowd-json"
    assert parse_scope({"domains": []}).source == "intigriti-json"
    assert parse_scope(b'{"scopes": [], "out_of_scope": []}').source == "yeswehack-json"
    assert parse_scope([{"endpoint": "a.example.com", "tier": "Tier 1"}]).include == ["a.example.com"]
    assert parse_scope([{"scope": "a.example.com", "scope_type": "api"}]).source == "yeswehack-json"
    text = parse_scope("In scope\nexample.com\n")
    assert text.source == "text" and text.include == ["example.com"]


def test_parse_scope_text_that_only_looks_like_json_falls_back_to_plain_text():
    p = parse_scope("[example.com](https://example.com)\n[*.example.org](https://example.org)\n")
    assert p.source == "text" and p.include == ["example.com", "*.example.org"]


def test_broken_json_is_never_reread_as_plain_text():
    broken = '{"out_of_scope": [\n  "blog.example.com",\n  ],}\n'
    with pytest.raises(ImportError_):
        parse_scope(broken)
    with pytest.raises(ImportError_):
        parse_scope('[\n  "blog.example.com",\n]\n')
    with pytest.raises(ImportError_):
        parse_scope('["example.com", "api.example.com"]')     # valid JSON, unknown shape


def test_parse_scope_explicit_platform_and_errors():
    assert parse_scope(H1_CSV, platform="HackerOne").source == "hackerone-csv"
    assert parse_scope({"structured_scopes": []}, platform="h1").source == "hackerone-json"
    assert parse_scope("identifier,asset_type\n", platform="text").source == "text"
    assert parse_scope({"scopes": ["a.example.com"]}, platform="ywh").include == ["a.example.com"]
    with pytest.raises(ValueError):
        parse_scope("example.com", platform="acme")
    with pytest.raises(ImportError_):
        parse_scope({"unrelated": True})
    with pytest.raises(ImportError_):
        parse_scope({"structured_scopes": []}, platform="hackerone-csv")
    with pytest.raises(ImportError_):
        parse_scope(12345)
    with pytest.raises(ImportError_):
        parse_scope("example.com", platform="bugcrowd")


# ---- diff ----------------------------------------------------------------------------

def test_diff_scope_reports_added_and_removed_rules():
    old = Scope(include=["example.com", "*.old.example.com"], exclude=["blog.example.com"], ports=[80, 443])
    p = parse_plain_text("example.com\n*.new.example.com:8443\nout: admin.example.com\n")
    d = diff_scope(old, p)
    assert d["added_include"] == ["*.new.example.com"]
    assert d["removed_include"] == ["*.old.example.com"]
    assert d["added_exclude"] == ["admin.example.com"]
    assert d["removed_exclude"] == ["blog.example.com"]
    assert d["added_ports"] == [8443] and d["removed_ports"] == []
    assert d["widens"] is True and d["unchanged"] is False


def test_diff_scope_against_nothing_and_against_itself():
    p = parse_plain_text("example.com\nout: blog.example.com\n")
    first = diff_scope(None, p)
    assert first["added_include"] == ["example.com"] and first["added_exclude"] == ["blog.example.com"]
    assert first["added_ports"] == [80, 443] and first["widens"] is True
    same = diff_scope(p.to_scope(), p)
    assert same["unchanged"] is True and same["widens"] is False
    narrower = diff_scope(Scope(["example.com", "x.example.com"], [], [80, 443]), p)
    assert narrower["widens"] is False and narrower["removed_include"] == ["x.example.com"]
    with pytest.raises(ValueError):
        diff_scope(None, ScopeProposal(include=["not a host"]))


# ---- redaction, determinism, hostile input -----------------------------------------------

def test_secrets_in_instructions_are_redacted_everywhere():
    password = "Hunt" + "er2-Very-Secret"
    aws = "AK" + "IA" + "1234567890ABCDEF"
    token = "gh" + "p_" + "a1B2" * 9
    stripe = "sk_" + "live_" + "a" * 24
    csv_text = (
        "identifier,asset_type,instruction,eligible_for_submission\n"
        "example.com,URL,\"Test account password: " + password + " and key " + aws
        + " Authorization: Bearer " + token + " plus " + stripe + "\",true\n"
        "https://api.example.com/?api_key=" + password + ",URL,,true\n"
    )
    p = parse_hackerone_csv(csv_text)
    dumped = text_of(p)
    for secret in (password, aws, token, stripe):
        assert secret not in dumped
    assert "redacted" in dumped
    assert p.include == ["example.com", "api.example.com"]


def test_private_key_block_in_text_is_redacted():
    body = "MIIB" + "x" * 40
    block = "-----BEGIN RSA PRIVATE " + "KEY-----" + body + "-----END RSA PRIVATE " + "KEY-----"
    p = parse_yeswehack_json({"scopes": [], "out_of_scope": ["Do not use this key " + block]})
    assert body not in text_of(p) and "[redacted private key]" in text_of(p)


def test_output_is_deterministic_and_json_serialisable():
    source = H1_CSV + "x.example.com,URL,,true,true,low\n"
    first, second = parse_scope(source).to_dict(), parse_scope(source).to_dict()
    assert first == second
    assert json.loads(json.dumps(first)) == first
    assert set(first) >= {"include", "exclude", "ports", "non_web_assets", "warnings", "rejected", "notes"}
    assert first["can_build_scope"] is True and first["needs_review"] is True


def test_control_characters_and_oversized_lines_are_never_turned_into_hosts():
    p = parse_plain_text("exam\x00ple.com\n" + "a." * 3000 + "com\nexample.com\n")
    assert p.include == ["example.com"]
    assert any("longer than" in w for w in p.warnings)
    assert "control characters" in p.rejected[0]["reason"]


def test_truncated_input_drops_the_cut_line():
    # The size limit falls right after "example.com" inside a longer hostname.
    head = MAX_SCOPE_CHARS - len("example.com")
    filler = "# filler\n" * (head // 9)
    rest = head - len(filler)
    filler += ("#" * (rest - 1) + "\n") if rest else ""
    text = filler + "example.com.evil.example.org\n"
    assert text[:MAX_SCOPE_CHARS].endswith("\nexample.com") and len(text) > MAX_SCOPE_CHARS
    p = parse_plain_text(text)
    assert p.include == [] and p.exclude == []
    assert any("was not read" in w for w in p.warnings)
    csv_text = "identifier,asset_type,eligible_for_submission\n" + filler[46:] + "example.com.evil.example.org,URL,true\n"
    assert parse_hackerone_csv(csv_text).include == []


def test_entry_budget_is_enforced():
    lines = "".join("h%d.example.com\n" % i for i in range(MAX_ENTRIES + 50))
    p = parse_plain_text(lines)
    assert len(p.include) == MAX_ENTRIES
    assert any("Only the first" in w for w in p.warnings)


def test_list_caps_keep_the_summary_warnings():
    lines = "".join("h%d.example.com/app\n" % i for i in range(MAX_ENTRIES + 5))
    p = parse_plain_text(lines + "out: " + "x" * 3000 + ".example.com\n")
    assert len(p.include) == MAX_ENTRIES and len(p.warnings) < 2100
    assert any("further warnings were omitted" in w for w in p.warnings)
    assert any("Only the first" in w for w in p.warnings)
    y = parse_yeswehack_json({"scopes": ["a.example.com"],
                              "out_of_scope": ["blog.example.com " + "word " * 600]})
    assert y.exclude == [] and any(w.startswith("Not enforced") for w in y.warnings)


def test_deeply_nested_and_oversized_json_are_clean_errors():
    with pytest.raises(ImportError_):
        parse_scope("[" * 100_000 + "]" * 100_000)
    with pytest.raises(ImportError_):
        parse_scope("{" + " " * (MAX_SCOPE_CHARS + 10) + "}")
    cyclic = {"data": {}}
    cyclic["data"]["data"] = cyclic
    with pytest.raises(ImportError_):
        parse_scope(cyclic)


def test_bytes_input_and_invalid_utf8():
    p = parse_plain_text(b"example.com\n\xff\xfe.example.org\nout: blog.example.com\n")
    assert p.include == ["example.com"] and p.exclude == ["blog.example.com"]


HOSTILE = {
    "wildcard-run": "*." * 500_000,
    "label-run": ("a" * 60 + ".") * 16_000,
    "pipes": "| " * 500_000,
    "bullets-and-brackets": "- [" * 340_000,
    "userinfo-run": "x:y@" * 250_000,
    "many-path-entries": "\n".join("*.%d.example.com/%s" % (i, "a/" * 20) for i in range(20_000)),
    "secret-words": "password: " * 100_000,
    "short-lines": "a.b\n" * 250_000,
    "table-rows": "| a.example.com | no | yes |\n" * 35_000,
    "markdown-links": "[a](b) " * 143_000,
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_megabyte_inputs_finish_quickly(name):
    payload = HOSTILE[name]
    assert len(payload) >= 900_000
    started = time.perf_counter()
    p = parse_scope(payload)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert isinstance(p.to_dict(), dict)
    for value in p.include + p.exclude:
        assert rule(value) == value


def test_hostile_csv_megabyte_finishes_quickly():
    payload = "identifier,asset_type,eligible_for_submission\n" + "*.a.example.com,WILDCARD,true\n" * 40_000
    started = time.perf_counter()
    p = parse_hackerone_csv(payload)
    assert time.perf_counter() - started < 2.0
    assert p.include == ["*.a.example.com"]


def test_undecided_entry_under_an_included_wildcard_is_called_out():
    p = parse_plain_text("In scope\n*.example.com\napi.example.com\n- admin.example.com\n")
    assert p.include == ["*.example.com", "api.example.com"]
    assert p.exclude == []
    assert any(r["entry"] == "- admin.example.com" for r in p.rejected)
    still = [w for w in p.warnings if w.startswith("Still in scope")]
    assert len(still) == 1
    assert "admin.example.com" in still[0] and "*.example.com" in still[0]


def test_host_mixed_with_free_text_under_a_wildcard_is_called_out():
    p = parse_plain_text("In scope\n*.example.com\nstaging.example.com is not ready, do not test\n")
    assert p.include == ["*.example.com"]
    assert any(w.startswith("Still in scope") and "staging.example.com" in w for w in p.warnings)


def test_undecided_entry_that_is_excluded_elsewhere_gets_no_still_in_scope_warning():
    p = parse_plain_text(
        "*.example.com\n\nSomething odd:\nold.example.com\n\nOut of scope\nold.example.com\n"
    )
    assert p.exclude == ["old.example.com"]
    assert not any(w.startswith("Still in scope") for w in p.warnings)


def test_undecided_entry_outside_every_include_gets_no_still_in_scope_warning():
    p = parse_plain_text("In scope\napi.example.com\nplain.example.com\n- other.example.org\n")
    assert "other.example.org" not in p.include
    assert not any(w.startswith("Still in scope") for w in p.warnings)


def test_many_undecided_entries_stay_fast_and_bounded():
    text = "In scope\n*.example.com\nplain.example.com\n" + "".join(
        "- h%d.example.com\n" % i for i in range(40_000)
    )
    started = time.perf_counter()
    p = parse_plain_text(text)
    assert time.perf_counter() - started < 2.0
    assert p.include == ["*.example.com", "plain.example.com"]
    assert len(p.warnings) < 5_000 and len(p.rejected) < 5_000
