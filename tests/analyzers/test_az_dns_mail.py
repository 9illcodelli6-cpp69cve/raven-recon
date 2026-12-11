"""Offline SPF, DMARC, DKIM, CAA and MX review: parsing, signals, dig text and posture."""
import ast
import base64
import json
import time
from pathlib import Path

import pytest

from raven.analyzers import Signal
from raven.analyzers import dns_mail as dm
from raven.analyzers.dns_mail import (
    SCOPE_NOTE,
    SPF_LOOKUP_LIMIT,
    analyze_caa,
    analyze_dkim,
    analyze_dmarc,
    analyze_domain_records,
    analyze_mx,
    analyze_ns_soa,
    analyze_spf,
    mail_spoofing_posture,
    parse_dig_output,
    parse_dkim,
    parse_dmarc,
    parse_spf,
)

DOMAIN = "example.com"
# Built from pieces: the repository rejects credential-shaped literals.
SECRET = "sk_" "live_" + "9f8e7d6c5b4a39281706f5e4"
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"

DIG_FULL = """
; <<>> DiG 9.18.24 <<>> example.com TXT
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242
;; QUESTION SECTION:
;example.com.\t\t\tIN\tTXT

;; ANSWER SECTION:
example.com.\t\t300\tIN\tTXT\t"v=spf1 include:_spf.google.com ~all"
example.com.\t\t300\tIN\tTXT\t"site-verification=abc123"

;; QUESTION SECTION:
;_dmarc.example.com.\t\tIN\tTXT

;; ANSWER SECTION:
_dmarc.example.com.\t300\tIN\tTXT\t"v=DMARC1; p=quarantine; rua=mailto:agg@example.com"

;; QUESTION SECTION:
;example.com.\t\t\tIN\tMX

;; ANSWER SECTION:
example.com.\t\t300\tIN\tMX\t10 aspmx.l.google.com.
example.com.\t\t300\tIN\tMX\t20 alt1.aspmx.l.google.com.

;; QUESTION SECTION:
;example.com.\t\t\tIN\tCAA

;; Query time: 12 msec
"""


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    found = [s for s in signals if s.kind == kind]
    assert found, f"{kind} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def _der(tag, content):
    size = len(content)
    if size < 0x80:
        head = bytes([size])
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + head + content


def rsa_key_der(bits, bare=False):
    modulus = b"\x00\xc5" + b"\xa7" * (bits // 8 - 1)
    key = _der(0x30, _der(0x02, modulus) + _der(0x02, b"\x01\x00\x01"))
    if bare:
        return key
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + _der(0x05, b""))
    return _der(0x30, algorithm + _der(0x03, b"\x00" + key))


def rsa_key_b64(bits, bare=False):
    return base64.b64encode(rsa_key_der(bits, bare)).decode()


# ---------------------------------------------------------------- SPF parsing

def test_parse_spf_keeps_mechanisms_and_qualifiers_in_order():
    record = parse_spf("v=spf1 ip4:192.0.2.0/24 ~include:_spf.example.net ?a -mx -all")
    assert record.is_spf and not record.errors
    assert record.mechanisms == (("+", "ip4"), ("~", "include"), ("?", "a"), ("-", "mx"), ("-", "all"))
    assert record.all_qualifier == "-"


def test_parse_spf_collects_include_redirect_and_exp_targets():
    record = parse_spf("v=spf1 include:a.example.net include:b.example.net "
                       "redirect=_spf.example.org exp=explain.example.org")
    assert record.includes == ("a.example.net", "b.example.net")
    assert record.redirect == "_spf.example.org"
    assert record.exp == "explain.example.org"
    assert record.all_qualifier == ""


def test_parse_spf_normalises_ip_networks():
    record = parse_spf("v=spf1 ip4:192.0.2.77/24 ip4:198.51.100.7 ip6:2001:DB8::1/32 -all")
    assert record.ip4 == ("192.0.2.0/24", "198.51.100.7/32")
    assert record.ip6 == ("2001:db8::/32",)
    assert [t.prefix4 for t in record.terms[:2]] == [24, 32]
    assert record.terms[2].prefix6 == 32


@pytest.mark.parametrize("term", [
    "ip4:192.0.2.0/33", "ip4:300.1.1.1", "ip4:192.0.2.0/024", "ip4", "ip4:",
    "ip6:2001:db8::/129", "ip6:not-an-address", "ip6:fe80::1%eth0", "ip4:192.0.2.0/-1",
])
def test_parse_spf_rejects_invalid_networks(term):
    record = parse_spf(f"v=spf1 {term} -all")
    assert record.errors and term[:8] in record.errors[0]
    assert record.ip4 == () and record.ip6 == ()


@pytest.mark.parametrize("qualifier", ["+", "-", "~", "?"])
def test_parse_spf_all_qualifier(qualifier):
    assert parse_spf(f"v=spf1 a {qualifier}all").all_qualifier == qualifier


def test_parse_spf_bare_all_defaults_to_pass():
    assert parse_spf("v=spf1 all").all_qualifier == "+"


def test_parse_spf_unknown_mechanism_is_an_error_but_unknown_modifier_is_not():
    bad = parse_spf("v=spf1 foo:bar.example -all")
    assert bad.unknown_terms == ("foo:bar.example",)
    assert any("unknown mechanism" in e for e in bad.errors)
    ok = parse_spf("v=spf1 a custom=value -all")
    assert ok.unknown_terms == ("custom=value",) and ok.errors == ()


def test_parse_spf_non_spf_text():
    for text in ("", "site-verification=abc", "v=spf10 -all", "v=spf2.0/pra -all", "spf1 -all"):
        record = parse_spf(text)
        assert not record.is_spf and record.terms == () and record.errors


def test_parse_spf_is_case_insensitive_and_tolerates_whitespace():
    record = parse_spf("  V=SPF1   INCLUDE:Mail.Example.NET  MX   -ALL  ")
    assert record.is_spf and not record.errors
    assert record.includes == ("Mail.Example.NET",)
    assert record.mechanisms[-1] == ("-", "all")


def test_parse_spf_joins_quoted_strings_and_records_their_lengths():
    record = parse_spf('"v=spf1 ip4:192.0.2.0/24 " "include:spf.example.net -all"')
    assert record.raw == "v=spf1 ip4:192.0.2.0/24 include:spf.example.net -all"
    assert record.string_lengths == (24, 28)
    assert record.includes == ("spf.example.net",)


def test_parse_spf_dual_cidr_on_a_and_mx():
    record = parse_spf("v=spf1 a/24 mx:mail.example.net/28//64 a:host.example.net//96 -all")
    assert not record.errors
    assert (record.terms[0].prefix4, record.terms[0].prefix6) == (24, None)
    assert (record.terms[1].value, record.terms[1].prefix4, record.terms[1].prefix6) == (
        "mail.example.net", 28, 64)
    assert record.terms[2].prefix6 == 96
    assert parse_spf("v=spf1 a/99 -all").errors


def test_parse_spf_duplicate_redirect_and_qualified_modifier_are_errors():
    assert any("more than once" in e for e in
               parse_spf("v=spf1 redirect=a.example redirect=b.example").errors)
    assert any("qualifier" in e for e in parse_spf("v=spf1 -redirect=a.example").errors)
    assert any("no argument" in e for e in parse_spf("v=spf1 all:x").errors)


def test_parse_spf_macros_are_accepted_without_expansion():
    record = parse_spf("v=spf1 exists:%{i}._spf.%{d2}.example.net -all")
    assert record.uses_macros and not record.errors
    assert record.lookup_terms == 1


def test_parse_spf_lookup_terms_stop_at_all_and_ignore_redirect_after_all():
    record = parse_spf("v=spf1 a mx -all include:late.example redirect=x.example")
    assert record.lookup_term_names == ("a", "mx")
    assert parse_spf("v=spf1 a redirect=x.example").lookup_term_names == ("a", "redirect")


def test_spf_record_to_dict_is_json_serialisable():
    data = parse_spf("v=spf1 ip4:192.0.2.0/24 include:x.example -all").to_dict()
    assert json.loads(json.dumps(data))["lookup_terms_lower_bound"] == 1
    assert data["terms"][0]["name"] == "ip4"


# --------------------------------------------------------------- SPF analysis

def test_analyze_spf_missing_is_info_and_low_when_domain_sends_mail():
    quiet = analyze_spf(["site-verification=abc"], domain=DOMAIN)
    assert kinds(quiet) == ["spf.missing"] and quiet[0].severity == "info"
    assert quiet[0].detail["scope_note"] == SCOPE_NOTE
    assert quiet[0].location == "TXT example.com"
    assert analyze_spf([], domain=DOMAIN, sends_mail=True)[0].severity == "low"


def test_analyze_spf_multiple_records_is_permerror():
    signals = analyze_spf(["v=spf1 -all", "v=spf1 a -all", "unrelated"], domain=DOMAIN)
    multiple = by_kind(signals, "spf.multiple-records")
    assert multiple.severity == "low" and multiple.detail["count"] == 2
    assert "permerror" in multiple.title


def test_analyze_spf_identical_duplicates_are_not_multiple_records():
    signals = analyze_spf(["v=spf1 -all", '"v=spf1 -all"', "v=spf1 -all"])
    assert "spf.multiple-records" not in kinds(signals)
    assert by_kind(signals, "spf.summary").detail["state"] == "fail"


def test_analyze_spf_pass_all_is_medium_and_neutral_all_is_low():
    plus = by_kind(analyze_spf(["v=spf1 +all"]), "spf.pass-all")
    assert plus.severity == "medium"
    assert by_kind(analyze_spf(["v=spf1 all"]), "spf.pass-all").severity == "medium"
    assert by_kind(analyze_spf(["v=spf1 a ?all"]), "spf.neutral-all").severity == "low"
    strict = analyze_spf(["v=spf1 a -all"])
    assert not {"spf.pass-all", "spf.neutral-all", "spf.no-terminal-all"} & set(kinds(strict))


def test_analyze_spf_missing_terminal_all_only_without_redirect():
    assert by_kind(analyze_spf(["v=spf1 a mx"]), "spf.no-terminal-all").severity == "low"
    redirected = analyze_spf(["v=spf1 redirect=_spf.example.net"])
    assert "spf.no-terminal-all" not in kinds(redirected)
    assert by_kind(redirected, "spf.summary").detail["state"] == "redirect"


def test_analyze_spf_ptr_mechanism():
    signal = by_kind(analyze_spf(["v=spf1 ptr:example.com -all"]), "spf.ptr-mechanism")
    assert signal.severity == "low"
    assert "spf.ptr-mechanism" not in kinds(analyze_spf(["v=spf1 a -all"]))


def test_analyze_spf_lookup_estimate_is_labelled_as_lower_bound():
    signal = by_kind(analyze_spf(["v=spf1 include:a.example a mx -all"]), "spf.lookup-estimate")
    assert signal.severity == "info"
    assert signal.detail["visible_lookup_terms"] == 3
    assert signal.detail["limit"] == SPF_LOOKUP_LIMIT == 10
    assert signal.detail["lower_bound"] is True
    assert "lower bound" in signal.title and "not counted" in signal.detail["note"]


def test_analyze_spf_lookup_limit_exceeded():
    includes = " ".join(f"include:s{i}.example.net" for i in range(11))
    signals = analyze_spf([f"v=spf1 {includes} -all"])
    signal = by_kind(signals, "spf.lookup-limit-exceeded")
    assert signal.severity == "low" and signal.detail["visible_lookup_terms"] == 11
    assert "spf.lookup-estimate" not in kinds(signals)
    assert "spf.lookup-estimate" not in kinds(analyze_spf(["v=spf1 ip4:192.0.2.1 -all"]))


def test_analyze_spf_broad_ip4_ranges():
    signal = by_kind(analyze_spf(["v=spf1 ip4:10.0.0.0/8 ip4:192.0.2.0/24 -all"]), "spf.broad-ip4")
    assert signal.severity == "low"
    assert signal.detail["networks"] == ["10.0.0.0/8"]
    assert signal.detail["matches_all_ipv4"] is False
    everything = by_kind(analyze_spf(["v=spf1 ip4:0.0.0.0/0 -all"]), "spf.broad-ip4")
    assert everything.detail["matches_all_ipv4"] is True
    assert "spf.broad-ip4" not in kinds(analyze_spf(["v=spf1 ip4:192.0.2.0/16 -ip4:10.0.0.0/8 -all"]))


def test_analyze_spf_broad_ip6_range():
    assert by_kind(analyze_spf(["v=spf1 ip6:2001:db8::/16 -all"]), "spf.broad-ip6").severity == "low"
    assert "spf.broad-ip6" not in kinds(analyze_spf(["v=spf1 ip6:2001:db8::/48 -all"]))


def test_analyze_spf_long_record_reports_split_awareness():
    body = " ".join(f"ip4:198.51.{i}.0/24" for i in range(20))
    joined = f"v=spf1 {body} -all"
    assert len(joined) > 255
    unknown = by_kind(analyze_spf([joined]), "spf.record-over-255")
    assert unknown.severity == "info" and unknown.detail["split_visible"] is False
    split = by_kind(analyze_spf([f'"{joined[:200]}" "{joined[200:]}"']), "spf.record-over-255")
    assert split.severity == "info" and split.detail["split_visible"] is True
    assert split.detail["string_lengths"] == [200, len(joined) - 200]
    oversize = by_kind(analyze_spf([f'"{joined}"']), "spf.record-over-255")
    assert oversize.severity == "low"
    assert "spf.record-over-255" not in kinds(analyze_spf(["v=spf1 -all"]))


def test_analyze_spf_deprecated_rr_type_note():
    signals = analyze_spf(["v=spf1 -all"], domain=DOMAIN, spf_rr_records=["v=spf1 -all"])
    note = by_kind(signals, "spf.deprecated-rr-type")
    assert note.severity == "info" and note.location == "SPF example.com"
    only_rr = analyze_spf([], spf_rr_records=["v=spf1 -all"])
    assert by_kind(only_rr, "spf.missing").detail["only_deprecated_rr_type"] is True


def test_analyze_spf_syntax_errors_unknown_modifiers_and_dead_terms():
    signals = analyze_spf(["v=spf1 bogus:thing custom=1 -all a redirect=x.example"])
    assert by_kind(signals, "spf.syntax-error").severity == "low"
    assert by_kind(signals, "spf.summary").detail["state"] == "invalid"
    assert by_kind(signals, "spf.unknown-modifier").detail["modifiers"] == ["custom"]
    dead = by_kind(signals, "spf.terms-after-all")
    assert dead.detail["mechanisms_after_all"] == ["a"] and dead.detail["redirect_ignored"] is True


# ---------------------------------------------------------------------- DMARC

def test_parse_dmarc_reads_all_common_tags():
    record = parse_dmarc("v=DMARC1; p=reject; sp=quarantine; np=reject; pct=40; adkim=s; aspf=r; "
                         "fo=1:d; ri=3600; rua=mailto:a@example.com,mailto:b@reports.example.net!10m; "
                         "ruf=mailto:f@example.com")
    assert record.is_dmarc and record.errors == ()
    assert (record.p, record.sp, record.np, record.pct) == ("reject", "quarantine", "reject", 40)
    assert (record.adkim, record.aspf, record.fo, record.ri) == ("s", "r", "1:d", 3600)
    assert len(record.rua) == 2 and len(record.ruf) == 1
    assert record.report_domains == ("example.com", "reports.example.net")
    assert record.present[:3] == ("v", "p", "sp")
    assert json.loads(json.dumps(record.to_dict()))["effective_policy"] == "reject"


def test_parse_dmarc_defaults():
    record = parse_dmarc('"v=DMARC1; p=none"')
    assert (record.pct, record.adkim, record.aspf, record.fo, record.ri) == (100, "r", "r", "0", 86400)
    assert record.effective_subdomain_policy == "none"


def test_parse_dmarc_flags_invalid_tags():
    record = parse_dmarc("v=DMARC1; p=block; pct=150; adkim=x; ri=soon; fo=9; novalue; p=none; "
                         "rua=https://collector.example/report,mailto:nodomain")
    text = " | ".join(record.errors)
    for needle in ("p: invalid policy", "pct: invalid", "adkim: invalid", "ri: invalid",
                   "fo: invalid", "tag without '='", "p: tag appears more than once",
                   "unsupported or malformed report URI", "without a valid domain"):
        assert needle in text
    assert record.p == "" and record.pct == 100 and record.rua == ()


def test_parse_dmarc_rejects_other_text_and_requires_p():
    assert not parse_dmarc("v=spf1 -all").is_dmarc
    assert not parse_dmarc("p=reject; v=DMARC1").is_dmarc
    missing = parse_dmarc("v=DMARC1; rua=mailto:a@example.com")
    assert "p: required policy tag is missing" in missing.errors
    assert missing.effective_policy == "none"
    assert parse_dmarc("v=DMARC1; sp=reject").effective_policy == ""
    assert "v: value must be exactly DMARC1" in parse_dmarc("v=dmarc1; p=none").errors


@pytest.mark.parametrize("sends_mail,severity", [(None, "low"), (True, "medium"), (False, "info")])
def test_analyze_dmarc_missing_priority_depends_on_mail_use(sends_mail, severity):
    signals = analyze_dmarc(["v=spf1 -all"], domain=DOMAIN, sends_mail=sends_mail)
    assert kinds(signals) == ["dmarc.missing"]
    assert signals[0].severity == severity
    assert signals[0].location == "TXT _dmarc.example.com"
    assert "out of scope" in signals[0].detail["scope_note"]


def test_analyze_dmarc_policy_none():
    signals = analyze_dmarc(["v=DMARC1; p=none; pct=50; rua=mailto:a@example.com"], domain=DOMAIN)
    assert by_kind(signals, "dmarc.policy-none").severity == "low"
    assert "dmarc.pct-partial" not in kinds(signals)
    assert by_kind(signals, "dmarc.summary").detail["state"] == "none"


def test_analyze_dmarc_pct_below_100():
    signals = analyze_dmarc(["v=DMARC1; p=reject; pct=25; rua=mailto:a@example.com"], domain=DOMAIN)
    partial = by_kind(signals, "dmarc.pct-partial")
    assert partial.severity == "low" and partial.detail["pct"] == 25
    assert "quarantine" in partial.detail["note"]
    assert "dmarc.pct-partial" not in kinds(analyze_dmarc(["v=DMARC1; p=reject; pct=100"]))


def test_analyze_dmarc_subdomain_policy_weaker_than_policy():
    weaker = analyze_dmarc(["v=DMARC1; p=reject; sp=none; rua=mailto:a@example.com"], domain=DOMAIN)
    assert by_kind(weaker, "dmarc.subdomain-policy-weaker").severity == "low"
    stronger = analyze_dmarc(["v=DMARC1; p=quarantine; sp=reject"], domain=DOMAIN)
    assert "dmarc.subdomain-policy-weaker" not in kinds(stronger)


def test_analyze_dmarc_no_rua_is_info():
    assert by_kind(analyze_dmarc(["v=DMARC1; p=reject"]), "dmarc.no-rua").severity == "info"
    with_rua = analyze_dmarc(["v=DMARC1; p=reject; rua=mailto:a@example.com"], domain=DOMAIN)
    assert "dmarc.no-rua" not in kinds(with_rua)


def test_analyze_dmarc_alignment_notes():
    default = by_kind(analyze_dmarc(["v=DMARC1; p=reject"]), "dmarc.alignment")
    assert default.title == "DMARC alignment: DKIM relaxed, SPF relaxed"
    assert default.detail["adkim_explicit"] is False
    strict = by_kind(analyze_dmarc(["v=DMARC1; p=reject; adkim=s; aspf=s"]), "dmarc.alignment")
    assert strict.title == "DMARC alignment: DKIM strict, SPF strict"
    assert strict.detail["aspf_explicit"] is True and strict.severity == "info"


def test_analyze_dmarc_external_report_destinations():
    record = "v=DMARC1; p=reject; rua=mailto:a@example.com,mailto:b@vendor.example.net; ruf=mailto:c@sub.example.com"
    external = by_kind(analyze_dmarc([record], domain=DOMAIN), "dmarc.external-report-destination")
    assert external.severity == "info" and external.detail["destinations"] == ["vendor.example.net"]
    assert "dmarc.external-report-destination" not in kinds(analyze_dmarc([record]))
    parent = analyze_dmarc(["v=DMARC1; p=reject; rua=mailto:a@example.com"], domain="mail.example.com")
    assert "dmarc.external-report-destination" not in kinds(parent)


def test_analyze_dmarc_multiple_records_invalid_and_unknown_tags():
    multiple = analyze_dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"], domain=DOMAIN)
    assert kinds(multiple) == ["dmarc.multiple-records"] and multiple[0].severity == "low"
    odd = analyze_dmarc(["v=DMARC1; p=sometimes; future=1"], domain=DOMAIN)
    assert by_kind(odd, "dmarc.invalid-tag").severity == "low"
    assert by_kind(odd, "dmarc.unknown-tag").detail["tags"] == ["future"]
    assert by_kind(odd, "dmarc.summary").detail["state"] == "invalid"


# ----------------------------------------------------------------------- DKIM

def test_parse_dkim_revoked_key():
    key = parse_dkim("v=DKIM1; k=rsa; p=")
    assert key.has_key_tag and key.revoked and key.key_bits_estimate is None
    signals = analyze_dkim("v=DKIM1; k=rsa; p=", selector="s1", domain=DOMAIN)
    assert by_kind(signals, "dkim.revoked").severity == "info"
    assert signals[0].location == "TXT s1._domainkey.example.com"


@pytest.mark.parametrize("bits", [512, 768, 1024, 2048, 3072, 4096])
def test_parse_dkim_rsa_size_from_der_structure(bits):
    key = parse_dkim(f"v=DKIM1; k=rsa; p={rsa_key_b64(bits)}")
    assert key.key_type == "rsa" and key.errors == ()
    assert key.key_bits_estimate == bits and key.key_bits_method == "der-modulus"
    assert key.to_dict()["key_bits_is_estimate"] is True


def test_parse_dkim_accepts_bare_rsa_public_key_and_split_base64():
    encoded = rsa_key_b64(2048, bare=True)
    key = parse_dkim(f'"v=DKIM1; p={encoded[:100]}" "{encoded[100:200]} {encoded[200:]}"')
    assert key.key_bits_estimate == 2048 and key.key_type == "rsa"
    assert key.key_b64_chars == len(encoded)


@pytest.mark.parametrize("bits", [512, 1024, 2048, 4096])
def test_parse_dkim_falls_back_to_der_length_estimate(bits):
    der = rsa_key_der(bits)
    broken = base64.b64encode(b"\xff" + der[1:]).decode()
    key = parse_dkim(f"v=DKIM1; k=rsa; p={broken}")
    assert len(der) == key.key_der_bytes
    assert key.key_bits_method == "der-length" and key.key_bits_estimate == bits
    assert any("not a parseable RSA" in e for e in key.errors)


def test_analyze_dkim_key_size_signals_say_estimate():
    weak = by_kind(analyze_dkim(f"v=DKIM1; p={rsa_key_b64(512)}"), "dkim.weak-rsa-key")
    assert weak.severity == "low" and "estimate" in weak.title
    assert weak.detail["key_bits_is_estimate"] is True and "Estimate" in weak.detail["note"]
    short = by_kind(analyze_dkim(f"v=DKIM1; p={rsa_key_b64(1024)}"), "dkim.short-rsa-key")
    assert short.severity == "info"
    strong = analyze_dkim(f"v=DKIM1; p={rsa_key_b64(2048)}")
    assert not {"dkim.weak-rsa-key", "dkim.short-rsa-key"} & set(kinds(strong))
    assert by_kind(strong, "dkim.summary").detail["key_bits_estimate"] == 2048


def test_dkim_ed25519_key_type_and_length():
    good = base64.b64encode(bytes(range(32))).decode()
    key = parse_dkim(f"v=DKIM1; k=ed25519; p={good}")
    assert (key.key_type, key.key_bits_estimate, key.key_bits_method) == ("ed25519", 256, "fixed")
    bad = parse_dkim("v=DKIM1; k=ed25519; p=" + base64.b64encode(b"x" * 20).decode())
    assert any("32 bytes" in e for e in bad.errors)
    unknown = analyze_dkim(f"v=DKIM1; k=dsa; p={good}")
    assert by_kind(unknown, "dkim.unknown-key-type").severity == "low"


def test_analyze_dkim_testing_flag_and_sha1_hash_list():
    key = rsa_key_b64(2048)
    signals = analyze_dkim(f"v=DKIM1; k=rsa; t=y:s; h=sha1; p={key}", selector="sel")
    assert by_kind(signals, "dkim.testing-flag").severity == "low"
    assert by_kind(signals, "dkim.sha1-only").severity == "low"
    both = analyze_dkim(f"v=DKIM1; h=sha1:sha256; t=s; p={key}")
    assert by_kind(both, "dkim.sha1-allowed").severity == "info"
    assert "dkim.testing-flag" not in kinds(both)
    clean = analyze_dkim(f"v=DKIM1; h=sha256; p={key}")
    assert not {"dkim.sha1-only", "dkim.sha1-allowed", "dkim.testing-flag"} & set(kinds(clean))


def test_analyze_dkim_malformed_records():
    assert kinds(analyze_dkim("v=DKIM1; k=rsa")) == ["dkim.malformed"]
    assert kinds(analyze_dkim("")) == ["dkim.malformed"]
    invalid = analyze_dkim("v=DKIM1; p=!!!not-base64!!!")
    assert by_kind(invalid, "dkim.invalid-tag").severity == "low"
    wrong_order = parse_dkim("k=rsa; v=DKIM2; p=")
    assert "v: must be the first tag" in wrong_order.errors
    assert "v: value must be exactly DKIM1" in wrong_order.errors


def test_dkim_public_key_is_never_echoed():
    encoded = rsa_key_b64(2048)
    signals = analyze_dkim(f"v=DKIM1; k=rsa; p={encoded}", selector="s1", domain=DOMAIN)
    blob = dump(signals) + json.dumps(parse_dkim(f"v=DKIM1; p={encoded}").to_dict())
    assert encoded not in blob and encoded[:40] not in blob


# ------------------------------------------------------------------------ CAA

def test_analyze_caa_missing_is_info_only():
    signals = analyze_caa([], domain=DOMAIN)
    assert kinds(signals) == ["caa.missing"] and signals[0].severity == "info"
    assert signals[0].location == "CAA example.com"


def test_analyze_caa_parses_issue_and_notes_default_wildcard_issuance():
    signals = analyze_caa(['0 issue "letsencrypt.org"', '0 issue "pki.goog; validationmethods=dns-01"',
                           '0 iodef "mailto:security@example.com"'], domain=DOMAIN)
    summary = by_kind(signals, "caa.summary")
    assert summary.detail["issue"] == ["letsencrypt.org", "pki.goog"]
    assert summary.detail["issuewild"] == [] and summary.detail["iodef_schemes"] == ["mailto"]
    wildcard = by_kind(signals, "caa.wildcard-follows-issue")
    assert wildcard.severity == "info" and wildcard.detail["issue"] == ["letsencrypt.org", "pki.goog"]
    assert all(s.severity == "info" for s in signals)


def test_analyze_caa_issuewild_present_and_issuance_forbidden():
    signals = analyze_caa(['0 issue ";"', '0 issuewild "digicert.com"'])
    assert "caa.wildcard-follows-issue" not in kinds(signals)
    summary = by_kind(signals, "caa.summary")
    assert summary.detail["issue_forbids_all"] is True
    assert summary.detail["issuewild"] == ["digicert.com"]
    only_wild = analyze_caa(["0 issuewild letsencrypt.org"])
    assert by_kind(only_wild, "caa.non-wildcard-unrestricted").severity == "info"


def test_analyze_caa_critical_unknown_and_malformed_records():
    signals = analyze_caa(['128 futureprop "x"', "not a caa record", '999 issue "ca.example"'])
    assert by_kind(signals, "caa.unknown-critical-property").detail["tags"] == ["futureprop"]
    assert by_kind(signals, "caa.malformed").detail["count"] == 2
    assert "caa.unknown-critical-property" not in kinds(analyze_caa(['0 futureprop "x"']))


# ------------------------------------------------------------------------- MX

def test_analyze_mx_null_mx():
    signals = analyze_mx(["0 ."], domain=DOMAIN)
    assert kinds(signals) == ["mx.null"] and signals[0].severity == "info"
    mixed = analyze_mx(["0 .", "10 mail.example.com."])
    assert by_kind(mixed, "mx.null-with-other-records").severity == "low"


def test_analyze_mx_ip_literal_target():
    signals = analyze_mx(["10 192.0.2.25", "20 2001:db8::25", "30 mail.example.com."], domain=DOMAIN)
    literal = by_kind(signals, "mx.ip-literal")
    assert literal.severity == "low"
    assert literal.detail["addresses"] == ["192.0.2.25", "2001:db8::25"]


def test_analyze_mx_target_that_owns_a_cname():
    signals = analyze_mx(["10 mail.example.com."], cname_owners=["MAIL.example.com.", "www.example.com"])
    alias = by_kind(signals, "mx.target-is-alias")
    assert alias.severity == "low" and alias.detail["targets"] == ["mail.example.com"]
    assert "mx.target-is-alias" not in kinds(analyze_mx(["10 mail.example.com."]))


def test_analyze_mx_recognises_hosted_providers_as_info():
    signals = analyze_mx(["10 example-com.mail.protection.outlook.com.", "5 aspmx.l.google.com.",
                          "20 mx1.selfhosted.example."])
    provider = by_kind(signals, "mx.hosted-provider")
    assert provider.severity == "info"
    assert provider.detail["providers"] == ["Google Workspace", "Microsoft 365"]
    hosts = [e["host"] for e in by_kind(signals, "mx.summary").detail["exchangers"]]
    assert hosts == ["aspmx.l.google.com", "example-com.mail.protection.outlook.com", "mx1.selfhosted.example"]
    assert "mx.hosted-provider" not in kinds(analyze_mx(["10 notgoogle.com.evil.example."]))


def test_analyze_mx_missing_and_malformed():
    assert kinds(analyze_mx([])) == ["mx.missing"]
    signals = analyze_mx(["mail.example.com.", "99999999 mail.example.com.", "10 bad host name"])
    assert kinds(signals) == ["mx.malformed"] and signals[0].detail["count"] == 3


# --------------------------------------------------------------------- NS/SOA

def test_analyze_ns_soa_light_notes():
    assert analyze_ns_soa() == []
    single = analyze_ns_soa(["ns1.example.net."], domain=DOMAIN)
    assert kinds(single) == ["ns.single-nameserver"] and single[0].severity == "info"
    assert analyze_ns_soa(["ns1.example.net.", "ns2.example.net."]) == []
    soa = analyze_ns_soa((), ["ns1.example.net. hostmaster.example.net. 2024010101 7200 3600 1209600 300",
                              "garbage"])
    assert by_kind(soa, "soa.summary").detail["serial"] == 2024010101
    assert "soa.malformed" in kinds(soa)
    assert by_kind(analyze_ns_soa(["192.0.2.53"]), "ns.ip-literal").severity == "low"


# ------------------------------------------------------------- dig / zone text

def test_parse_dig_output_full_dig_answer_sections():
    parsed = parse_dig_output(DIG_FULL)
    assert parsed["example.com"] == [
        ("TXT", "v=spf1 include:_spf.google.com ~all"),
        ("TXT", "site-verification=abc123"),
        ("MX", "10 aspmx.l.google.com."),
        ("MX", "20 alt1.aspmx.l.google.com."),
    ]
    assert parsed["_dmarc.example.com"] == [
        ("TXT", "v=DMARC1; p=quarantine; rua=mailto:agg@example.com")]
    assert set(parsed) == {"example.com", "_dmarc.example.com"}


def test_parse_dig_output_short_form_lines_have_no_owner():
    text = ('"v=spf1 a mx ~all"\n10 mail.example.com.\n0 issue "letsencrypt.org"\n'
            "ns1.example.net.\n192.0.2.10\n2001:db8::10\n"
            "ns1.example.net. hostmaster.example.net. 7 7200 3600 1209600 300\n"
            "v=DMARC1; p=reject; rua=mailto:a@example.com\n")
    assert parse_dig_output(text) == {"": [
        ("TXT", "v=spf1 a mx ~all"),
        ("MX", "10 mail.example.com."),
        ("CAA", '0 issue "letsencrypt.org"'),
        ("NAME", "ns1.example.net."),
        ("A", "192.0.2.10"),
        ("AAAA", "2001:db8::10"),
        ("SOA", "ns1.example.net. hostmaster.example.net. 7 7200 3600 1209600 300"),
        ("TXT", "v=DMARC1; p=reject; rua=mailto:a@example.com"),
    ]}


def test_parse_dig_output_rejoins_txt_chunks_and_escapes():
    text = 'example.com. 60 IN TXT "v=spf1 include:a.example " "include:b.example" " -all"\n' \
           'example.com. 60 IN TXT "say \\"hi\\" \\065 back\\\\slash; not a comment" ; real comment\n'
    assert parse_dig_output(text)["example.com"] == [
        ("TXT", "v=spf1 include:a.example include:b.example -all"),
        ("TXT", 'say "hi" A back\\slash; not a comment'),
    ]


def test_parse_dig_output_zone_file_style():
    zone = """$ORIGIN example.org.
$TTL 1h
@   IN SOA ns1.example.org. hostmaster.example.org. (
        2024010101 ; serial
        7200 3600 1209600 3600 )
        IN NS ns1
        IN MX 10 mail
@       3600 IN TXT ( "v=spf1 ip4:192.0.2.0/24 "
                      "-all" )
_dmarc  IN TXT "v=DMARC1; p=reject"
sel._domainkey 300 TXT "v=DKIM1; p="
mail    CNAME ghs.example.net.
other.example.net. IN A 192.0.2.9
"""
    parsed = parse_dig_output(zone)
    assert parsed["example.org"] == [
        ("SOA", "ns1.example.org. hostmaster.example.org. 2024010101 7200 3600 1209600 3600"),
        ("NS", "ns1.example.org."),
        ("MX", "10 mail.example.org."),
        ("TXT", "v=spf1 ip4:192.0.2.0/24 -all"),
    ]
    assert parsed["_dmarc.example.org"] == [("TXT", "v=DMARC1; p=reject")]
    assert parsed["sel._domainkey.example.org"] == [("TXT", "v=DKIM1; p=")]
    assert parsed["mail.example.org"] == [("CNAME", "ghs.example.net.")]
    assert parsed["other.example.net"] == [("A", "192.0.2.9")]


def test_parse_dig_output_origin_argument_completes_relative_owners():
    text = "@ IN TXT v=spf1 -all\n_dmarc TXT v=DMARC1; p=none\nwww.example.com 60 IN CNAME h.example.net.\n"
    assert parse_dig_output(text, origin="Example.COM.") == {
        "example.com": [("TXT", "v=spf1 -all")],
        "_dmarc.example.com": [("TXT", "v=DMARC1; p=none")],
        "www.example.com": [("CNAME", "h.example.net.")],
    }


def test_parse_dig_output_skips_noise_directives_and_duplicates():
    text = ("$INCLUDE /etc/passwd\n$GENERATE 1-5 host$ A 192.0.2.$\n;; comment\n\n???\n"
            "example.com. IN TXT \"a\"\nexample.com. 300 IN TXT \"a\"\n"
            "example.com. IN TYPE99 \"v=spf1 -all\"\nTXT \"typed without owner\"\n"
            "random words that are not a record\n")
    assert parse_dig_output(text) == {
        "example.com": [("TXT", "a"), ("SPF", "v=spf1 -all")],
        "": [("TXT", "typed without owner")],
    }


@pytest.mark.parametrize("text", [None, "", b"", 12345, "\x00\x01\x02", "(((", '"', "IN", "$ORIGIN",
                                  "a" * 70000, "\n".join(["TXT"] * 50), b"\xff\xfe TXT \x80"])
def test_parse_dig_output_never_raises_on_odd_input(text):
    assert isinstance(parse_dig_output(text), dict)


# ------------------------------------------------------ analyze_domain_records

def test_analyze_domain_records_runs_every_analyzer():
    signals = analyze_domain_records(DOMAIN, DIG_FULL)
    found = set(kinds(signals))
    assert {"spf.summary", "spf.softfail-all", "dmarc.summary", "mx.summary",
            "mx.hosted-provider", "caa.missing"} <= found
    assert "dmarc.missing" not in found and "spf.missing" not in found
    assert all(isinstance(s, Signal) and s.analyzer == "dns_mail" for s in signals)
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_analyze_domain_records_absence_confidence_uses_dig_question_section():
    queried = by_kind(analyze_domain_records(DOMAIN, DIG_FULL), "caa.missing")
    assert queried.confidence == 0.9 and queried.detail["queried_in_supplied_output"] is True
    short = analyze_domain_records(DOMAIN, '"v=spf1 -all"\n')
    for kind in ("dmarc.missing", "mx.missing", "caa.missing"):
        signal = by_kind(short, kind)
        assert signal.confidence == 0.4 and signal.detail["queried_in_supplied_output"] is False


def test_analyze_domain_records_dmarc_missing_is_medium_only_when_mail_is_sent():
    sending = analyze_domain_records(DOMAIN, "example.com. IN MX 10 mail.example.com.\n")
    assert by_kind(sending, "dmarc.missing").severity == "medium"
    assert by_kind(sending, "spf.missing").severity == "low"
    null_mx = analyze_domain_records(DOMAIN, "example.com. IN MX 0 .\n")
    assert by_kind(null_mx, "dmarc.missing").severity == "info"
    assert by_kind(null_mx, "spf.missing").severity == "info"
    nothing = analyze_domain_records(DOMAIN, "")
    assert by_kind(nothing, "dmarc.missing").severity == "low"


def test_analyze_domain_records_accepts_parsed_dict_with_same_result():
    from_text = analyze_domain_records(DOMAIN, DIG_FULL)
    from_dict = analyze_domain_records(DOMAIN, parse_dig_output(DIG_FULL))
    assert sorted(kinds(from_text)) == sorted(kinds(from_dict))
    relative = analyze_domain_records(DOMAIN, {"@": [("TXT", "v=spf1 -all")],
                                               "_dmarc": [("TXT", "v=DMARC1; p=reject")],
                                               "": [("MX", "0 .")]})
    assert {"spf.summary", "dmarc.summary", "mx.null"} <= set(kinds(relative))


def test_analyze_domain_records_classifies_ownerless_short_lines_by_content():
    key = rsa_key_b64(1024)
    text = (f'"v=spf1 include:_spf.example.net -all"\n"v=DMARC1; p=reject; rua=mailto:a@example.com"\n'
            f'"v=DKIM1; k=rsa; p={key}"\n10 mail.example.com.\n')
    signals = analyze_domain_records(DOMAIN, text)
    found = set(kinds(signals))
    assert {"spf.summary", "dmarc.summary", "dkim.summary", "dkim.short-rsa-key", "mx.summary"} <= found
    assert not {"spf.missing", "dmarc.missing", "spf.multiple-records"} & found


def test_analyze_domain_records_dkim_selector_alias_and_misplaced_dmarc():
    text = ("example.com. IN TXT \"v=DMARC1; p=reject\"\n"
            "s2024._domainkey.example.com. IN TXT \"v=DKIM1; k=rsa; t=y; p=\"\n"
            "example.com. IN MX 10 mx.example.com.\n"
            "mx.example.com. IN CNAME mail.vendor.example.\n"
            "other.example.net. IN TXT \"v=spf1 +all\"\n"
            "example.com. IN SPF \"v=spf1 -all\"\n")
    signals = analyze_domain_records(DOMAIN, text)
    assert by_kind(signals, "dmarc.misplaced-record").severity == "info"
    assert by_kind(signals, "dkim.testing-flag").location == "TXT s2024._domainkey.example.com"
    assert by_kind(signals, "mx.target-is-alias").detail["targets"] == ["mx.example.com"]
    assert "spf.deprecated-rr-type" in kinds(signals)
    assert "spf.pass-all" not in kinds(signals)      # the +all record belongs to another name
    assert "dmarc.missing" in kinds(signals)


def test_analyze_domain_records_same_value_with_and_without_owner_is_one_record():
    text = 'example.com. IN TXT "v=spf1 -all"\n"v=spf1 -all"\n'
    assert "spf.multiple-records" not in kinds(analyze_domain_records(DOMAIN, text))


@pytest.mark.parametrize("domain", ["", None, "not a domain", "exa mple.com", "*.example.com", "a" * 300, "http://x/"])
def test_analyze_domain_records_rejects_invalid_domain(domain):
    with pytest.raises(ValueError):
        analyze_domain_records(domain, DIG_FULL)


# -------------------------------------------------------------------- posture

def _posture(spf, dmarc):
    signals = analyze_spf([spf] if spf else [], domain=DOMAIN)
    signals += analyze_dmarc([dmarc] if dmarc else [], domain=DOMAIN)
    return mail_spoofing_posture(signals)


def test_posture_reject_quarantine_and_none():
    rejected = _posture("v=spf1 -all", "v=DMARC1; p=reject")
    assert rejected["spoofed_mail_likely"] == "rejected"
    assert rejected["spf"] == {"state": "fail", "all_qualifier": "-"}
    assert rejected["dmarc"] == {"state": "reject", "policy": "reject", "subdomain_policy": "reject", "pct": 100}
    assert _posture("v=spf1 ~all", "v=DMARC1; p=quarantine")["spoofed_mail_likely"] == "quarantined"
    monitoring = _posture("v=spf1 -all", "v=DMARC1; p=none")
    assert monitoring["spoofed_mail_likely"] == "delivered"
    assert any("envelope sender" in line for line in monitoring["basis"])


def test_posture_is_always_marked_as_inference():
    for posture in (_posture("v=spf1 -all", "v=DMARC1; p=reject"), _posture("", ""),
                    mail_spoofing_posture([])):
        assert posture["is_inference"] is True
        assert "Inference" in posture["caveat"] and posture["basis"]


def test_posture_missing_dmarc_means_delivered_and_no_signals_means_unknown():
    missing = _posture("v=spf1 -all", "")
    assert missing["dmarc"]["state"] == "missing" and missing["spoofed_mail_likely"] == "delivered"
    assert _posture("", "")["spf"]["state"] == "missing"
    empty = mail_spoofing_posture([])
    assert empty["spoofed_mail_likely"] == "unknown"
    assert empty["spf"]["state"] == "unknown" and empty["dmarc"]["state"] == "unknown"
    assert mail_spoofing_posture(None)["spoofed_mail_likely"] == "unknown"
    assert mail_spoofing_posture([1, "x", None, {"kind": 5}])["spoofed_mail_likely"] == "unknown"


def test_posture_subdomain_policy_partial_enforcement_and_pass_all():
    weaker = _posture("v=spf1 -all", "v=DMARC1; p=reject; sp=none; pct=30")
    assert weaker["spoofed_mail_likely"] == "rejected"
    assert weaker["subdomain_spoofed_mail_likely"] == "delivered"
    assert weaker["partial_enforcement"] is True and weaker["dmarc"]["pct"] == 30
    open_spf = _posture("v=spf1 +all", "v=DMARC1; p=reject")
    assert open_spf["spf"]["state"] == "pass-all"
    assert open_spf["spoofed_mail_likely"] == "delivered"
    multiple = mail_spoofing_posture(analyze_dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"]))
    assert multiple["dmarc"]["state"] == "multiple" and multiple["spoofed_mail_likely"] == "delivered"


def test_posture_accepts_serialised_signals():
    signals = analyze_domain_records(DOMAIN, DIG_FULL)
    assert mail_spoofing_posture([s.to_dict() for s in signals]) == mail_spoofing_posture(signals)
    assert mail_spoofing_posture(signals)["spoofed_mail_likely"] == "quarantined"


# ------------------------------------------- redaction, hostility, determinism

def test_secret_in_spf_record_never_appears_in_output():
    record = f"v=spf1 include:_spf.example.net apikey={SECRET} {AWS_ID}:x -all"
    signals = analyze_spf([record, f"note token={SECRET}"], domain=DOMAIN)
    blob = dump(signals) + json.dumps(parse_spf(record).to_dict())
    assert SECRET not in blob and AWS_ID not in blob
    assert "redacted" in blob and "_spf.example.net" in blob


def test_secret_in_dmarc_dkim_caa_and_mx_text_never_appears_in_output():
    dmarc = f"v=DMARC1; p=bogus{SECRET}; secret={SECRET}; rua=mailto:a@example.com"
    dkim = f"v=DKIM1; k={SECRET}; n=password={SECRET}; p="
    signals = (analyze_dmarc([dmarc], domain=DOMAIN) + analyze_dkim(dkim, selector="s1")
               + analyze_caa([f'0 issue "{SECRET}"', f"junk {SECRET}"])
               + analyze_mx([f"10 {SECRET}!", f"x {SECRET}"])
               + analyze_ns_soa([f"{SECRET} bad"], [f"soa {SECRET}"]))
    blob = dump(signals) + json.dumps(parse_dmarc(dmarc).to_dict()) + json.dumps(parse_dkim(dkim).to_dict())
    assert SECRET not in blob
    assert "redacted" in blob


def test_secret_shaped_dns_names_are_masked_everywhere():
    label = SECRET.lower()
    host = f"{label}.example.net"
    text = (f"example.com. IN MX 10 {host}.\n{host}. IN CNAME x.example.org.\n"
            f"example.com. IN NS {host}.\n"
            f"example.com. IN SOA {host}. hostmaster.{host}. 1 2 3 4 5\n"
            f'example.com. IN CAA 0 issue "{host}"\n'
            f'example.com. IN TXT "v=spf1 include:{host} redirect={host}"\n'
            f'_dmarc.example.com. IN TXT "v=DMARC1; p=none; rua=mailto:a@{host}; {label}=1"\n'
            f'{label}._domainkey.example.com. IN TXT "v=DKIM1; h={label}; t={label}; p="\n')
    signals = analyze_domain_records(DOMAIN, text)
    assert {"mx.target-is-alias", "caa.summary", "dmarc.external-report-destination",
            "dkim.revoked", "ns.single-nameserver", "soa.summary"} <= set(kinds(signals))
    blob = dump(signals) + json.dumps(mail_spoofing_posture(signals))
    blob += json.dumps(parse_spf(f"v=spf1 include:{host} -all").to_dict())
    blob += json.dumps(parse_dmarc(f"v=DMARC1; p=none; rua=mailto:a@{host}; {label}=1").to_dict())
    blob += json.dumps(parse_dkim(f"v=DKIM1; h={label}; s={label}; p=").to_dict())
    blob += dump(analyze_spf(["v=spf1 -all"], domain=host) + analyze_dkim("v=DKIM1; p=", selector=label))
    assert label not in blob and "redacted" in blob
    assert "example.net" in blob        # ordinary labels stay readable


def test_ordinary_names_are_not_masked():
    signals = analyze_mx(["10 example-com.mail.protection.outlook.com.", "20 xoxo-relay.example.net."])
    hosts = [e["host"] for e in by_kind(signals, "mx.summary").detail["exchangers"]]
    assert hosts == ["example-com.mail.protection.outlook.com", "xoxo-relay.example.net"]


def test_secret_in_dig_text_never_appears_in_signals():
    text = (f'example.com. IN TXT "v=spf1 exp={SECRET}.example.com token={SECRET} +all"\n'
            f'_dmarc.example.com. IN TXT "v=DMARC1; p=none; auth_token={SECRET}"\n'
            f'example.com. IN TXT "internal-secret={SECRET}"\n')
    signals = analyze_domain_records(DOMAIN, text)
    assert "spf.pass-all" in kinds(signals)
    assert SECRET not in dump(signals)
    assert SECRET not in json.dumps(mail_spoofing_posture(signals))


def test_output_is_deterministic():
    text = DIG_FULL + '\nexample.com. IN CAA 0 issue "letsencrypt.org"\n'
    first = dump(analyze_domain_records(DOMAIN, text))
    for _ in range(3):
        assert dump(analyze_domain_records(DOMAIN, text)) == first
    shuffled = ["v=DMARC1; p=reject; rua=mailto:b@example.com,mailto:a@example.com"]
    assert dump(analyze_dmarc(shuffled, domain=DOMAIN)) == dump(analyze_dmarc(shuffled, domain=DOMAIN))
    assert parse_dig_output(text) == parse_dig_output(text)


HOSTILE_INPUTS = [
    None, "", b"\xff\xfe\x00", 0, 3.5, [], [None, 1, b"v=spf1 -all"], "\x00" * 100, '"' * 999,
    "v=spf1 " + "+" * 5000, "v=spf1 " + "a:" * 3000, "v=DMARC1;" + "=;" * 3000, "v=DMARC1; p",
    "v=DKIM1; p=" + "A" * 9000, "v=DKIM1; p=AAAA", "v=DKIM1; p=MIIB", "v=spf1 ip6:::::/0",
    "v=spf1 ip4:1.2.3.4/\u0661\u0662 -all", "v=DMARC1; pct=\u0661\u0660; p=none", {"not": "a list"}, object(),
]


@pytest.mark.parametrize("value", HOSTILE_INPUTS, ids=lambda v: type(v).__name__)
def test_malformed_input_gives_clean_results(value):
    assert isinstance(parse_spf(value).to_dict(), dict)
    assert isinstance(parse_dmarc(value).to_dict(), dict)
    assert isinstance(parse_dkim(value).to_dict(), dict)
    signals = (analyze_spf(value, domain=value) + analyze_dmarc(value, domain=value)
               + analyze_dkim(value, selector=value, domain=value) + analyze_caa(value)
               + analyze_mx(value, cname_owners=[value]) + analyze_ns_soa(value, value)
               + analyze_domain_records(DOMAIN, value if not isinstance(value, (list, dict)) else str(value)))
    assert all(isinstance(s, Signal) for s in signals)
    json.loads(dump(signals))
    assert isinstance(mail_spoofing_posture(signals), dict)


def test_non_ascii_digits_are_not_accepted_as_numbers():
    two, zero = "\u0662", "\u0660"
    assert parse_spf(f"v=spf1 ip4:192.0.2.0/1{two} -all").errors
    assert parse_spf(f"v=spf1 a/{two}{zero} -all").errors
    assert "pct: invalid value" in " ".join(parse_dmarc(f"v=DMARC1; p=none; pct=1{zero}").errors)
    assert parse_dmarc(f"v=DMARC1; p=none; ri={two}{zero}").ri == 86400
    assert kinds(analyze_mx([f"1{zero} mail.example.com."])) == ["mx.malformed"]
    assert kinds(analyze_caa([f'{zero} issue "ca.example"'])) == ["caa.malformed"]
    assert parse_dig_output(f"example.com. {two}{zero} IN A 192.0.2.1\n1{zero} mail.example.com.\n") == {}


def test_der_parser_survives_truncated_and_lying_lengths():
    der = rsa_key_der(2048)
    for blob in (der[:10], der[:150], b"\x30\x84\xff\xff\xff\xff", b"\x30\x80", b"\x30\x03\x02\x01",
                 b"\x30\x06\x30\x00\x03\x02\x00\x30", b"\x30\x02\x02\x00", b""):
        key = parse_dkim("v=DKIM1; p=" + base64.b64encode(blob).decode())
        assert key.key_bits_method in ("", "der-length")
        assert isinstance(analyze_dkim("v=DKIM1; p=" + base64.b64encode(blob).decode()), list)


def test_mapping_input_with_odd_shapes_is_tolerated():
    odd = {"": "v=spf1 -all", 5: [("TXT", "x")], "bad name!": [("TXT", "x")], "@": [("TXT",), "str", None,
           ("NOPE", "x"), ("TXT", None), ("TXT", "v=spf1 ~all"), ["MX", "10 mail.example.com."]]}
    signals = analyze_domain_records(DOMAIN, odd)
    assert by_kind(signals, "spf.summary").detail["state"] == "softfail"
    assert "mx.summary" in kinds(signals)


def test_severity_never_exceeds_medium_and_medium_is_reserved():
    samples = [
        analyze_spf(["v=spf1 +all ptr ip4:0.0.0.0/0 bogus"], domain=DOMAIN, sends_mail=True),
        analyze_spf(["v=spf1 -all", "v=spf1 +all"], sends_mail=True),
        analyze_dmarc([], sends_mail=True), analyze_dmarc(["v=DMARC1; p=none; sp=none; pct=1"]),
        analyze_dkim(f"v=DKIM1; t=y; h=sha1; p={rsa_key_b64(512)}"),
        analyze_caa(["garbage"]), analyze_mx(["0 .", "10 192.0.2.1"]),
        analyze_domain_records(DOMAIN, "example.com. IN MX 10 192.0.2.1\n"),
    ]
    medium = set()
    for signals in samples:
        for signal in signals:
            assert signal.severity in ("info", "low", "medium")
            assert "vulnerab" not in signal.title.lower()
            if signal.severity == "medium":
                medium.add(signal.kind)
    assert medium == {"spf.pass-all", "dmarc.missing"}


def test_mail_signals_carry_the_programme_scope_note():
    signals = (analyze_spf(["v=spf1 ?all"]) + analyze_dmarc(["v=DMARC1; p=none"])
               + analyze_dkim("v=DKIM1; p="))
    assert signals and all(s.detail["scope_note"] == SCOPE_NOTE for s in signals)
    assert "informational or out of scope" in SCOPE_NOTE


def test_performance_guard_on_one_megabyte_hostile_inputs():
    blobs = [
        '"\\"' * 350_000,
        " ;" * 500_000,
        "(" * 1_000_000,
        "\n" * 1_000_000,
        ('example.com. 300 IN TXT "v=spf1 ' + "a " * 100 + '-all"\n') * 4000,
        "v=DMARC1;" + "p=none;" * 140_000,
        "v = " * 250_000,
        ('"' + "a" * 8000 + "\n") * 125,
        "example.com. IN TXT \"v=spf1 " + "include:a.b " * 80_000 + "\"",
    ]
    for blob in blobs:
        assert len(blob) >= 900_000
        start = time.perf_counter()
        analyze_domain_records(DOMAIN, blob)
        parse_spf(blob), parse_dmarc(blob), parse_dkim(blob)
        analyze_spf([blob]), analyze_dmarc([blob]), analyze_dkim(blob)
        analyze_caa([blob]), analyze_mx([blob]), analyze_ns_soa([blob], [blob])
        assert time.perf_counter() - start < 2.0


def test_large_record_counts_are_bounded():
    many = [f"v=spf1 include:s{i}.example.net -all" for i in range(5000)]
    signals = analyze_spf(many)
    assert by_kind(signals, "spf.multiple-records").detail["count"] == dm.MAX_RECORDS
    lines = "\n".join(f"h{i}.example.com. IN A 192.0.2.1" for i in range(dm.MAX_PARSED_RECORDS + 50))
    assert sum(len(v) for v in parse_dig_output(lines).values()) == dm.MAX_PARSED_RECORDS


# ------------------------------------------------------------- module contract

def test_module_is_offline_and_exports_its_public_api():
    source = Path(dm.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "base").split(".")[0])
    assert imported <= {"__future__", "base64", "binascii", "ipaddress", "re", "dataclasses",
                        "itertools", "typing", "base"}
    for name in dm.__all__:
        assert hasattr(dm, name), name
    assert len(set(dm.__all__)) == len(dm.__all__)
    assert source.startswith('"""') and "from __future__ import annotations" in source
    for forbidden in ("eval(", "exec(", "open(", "pickle"):
        assert forbidden not in source


def test_result_dataclasses_are_frozen_and_serialisable():
    spf, dmarc, dkim = parse_spf("v=spf1 -all"), parse_dmarc("v=DMARC1; p=none"), parse_dkim("v=DKIM1; p=")
    for record in (spf, dmarc, dkim, spf.terms[0]):
        json.dumps(record.to_dict())
        with pytest.raises(Exception):
            record.raw = "changed"
