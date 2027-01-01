"""Lists that open something, a program's scope and the trusted sources, close when in doubt."""
import pytest

from raven.program_agent.policy import ProgramScope, ScopeItem, ScopeType as T
from raven.program_agent.program import _policy_from_dict
from raven.sec_ai.research import is_trusted


def scope(inside, outside=()):
    s = ProgramScope()
    for value, kind in inside:
        s.add_in_scope(value, kind)
    for value, kind in outside:
        s.add_out_of_scope(value, kind)
    return s


APP = scope([("https://app.example.test/shop", T.URL)], [("https://app.example.test/shop/Admin?x=1", T.URL)])
WIDE = scope([("Example.test", T.DOMAIN), ("10.0.0.0/8", T.CIDR), ("*.w.test", T.WILDCARD), ("203.0.113.7", T.IP)],
             [("Admin.example.test", T.DOMAIN), ("10.1.0.0/16", T.CIDR), ("*.x.w.test", T.WILDCARD)])


@pytest.mark.parametrize("url", ["https://app.example.test/shop", "https://APP.example.test/shop/a?b=1", "https://app.example.test:443/shop/"])
def test_url_entry(url):
    assert APP.is_in_scope(url)


@pytest.mark.parametrize("url", [
    "https://app.example.test/", "https://app.example.test/shopping", "http://app.example.test/shop", "https://app.example.test:444/shop",
    "https://app.example.test.evil.test/shop", "https://app.example.test@evil.test/shop", "https://app.example.test/shop/admin/x",
    "https://app.example.test/shop/%61dmin", "https://app.example.test/shop/x/../admin", "https://app.example.test/shop/%252e%252e/x", "https://app.example.test/shop//admin",
    "https://app.example.test/shop/a;b", "//app.example.test/shop", "javascript:alert(1)", "", "https://app.example.test\\@evil.test/shop"])
def test_url_entry_refuses(url):
    assert not APP.is_in_scope(url)


@pytest.mark.parametrize("target,want", [
    ("https://example.test/", True), ("x.example.test", True), ("https://10.9.0.1/", True), ("https://a.w.test/", True), ("http://203.0.113.7/", True),
    ("https://admin.example.test/", False), ("https://a.ADMIN.example.test./", False), ("https://10.1.2.3/", False), ("http://[::ffff:10.1.2.3]/", False),
    ("https://w.test/", False), ("https://x.w.test/", False), ("https://y.x.w.test/", False), ("https://xexample.test/", False), ("https://1.203.0.113.7/", False),
    ("http://0x0a010203/", False)])
def test_hosts_and_networks(target, want):
    assert WIDE.is_in_scope(target) is want


@pytest.mark.parametrize("value,kind", [("10.0.0.0/40", T.CIDR), ("", T.DOMAIN), ("foo*.x.test", T.DOMAIN), ("http://x.test/", T.DOMAIN), ("a b", T.WILDCARD), ("x.test", T.IP),
                                        ("ftp://x.test/", T.URL), ("https://x.test/a/%252e%252e/%2525", T.URL)])
def test_an_entry_that_cannot_be_read_is_an_error(value, kind):
    with pytest.raises(ValueError):
        ScopeItem(value, kind, in_scope=False)


def test_a_stored_program_with_a_broken_exclusion_is_closed():
    items = [{"value": "example.test"}, {"value": "10.0.0.0/99", "scope_type": "cidr", "in_scope": False}]
    assert not _policy_from_dict({"program_id": "p", "scope_items": items}).is_target_allowed("https://example.test/")
    assert _policy_from_dict({"program_id": "p", "scope_items": items[:1]}).is_target_allowed("https://example.test/")
    assert not _policy_from_dict({"program_id": "p", "scope_items": [{"value": "10.0.0.0/8", "scope_type": "unheard of"}]}).is_target_allowed("10.0.0.1")


@pytest.mark.parametrize("url", [
    "https://github.com/owasp/cheatsheetseries/blob/master/cheatsheets/x.md", "https://github.com/projectdiscovery/nuclei/releases", "https://github.com/OWASP/wstg",
    "https://github.com/projectdiscovery/nuclei/security/advisories/GHSA-aaaa-bbbb-cccc", "https://www.cisa.gov/x", "https://mas.owasp.org/MASTG/",
    "https://learn.microsoft.com/en-us/azure/x?view=azure-cli-latest&tabs=bash", "https://datatracker.ietf.org/doc/html/rfc9110",
    "https://datatracker.ietf.org/doc/draft-ietf-oauth-x/", "https://raw.githubusercontent.com/owasp/wstg/refs/heads/master/x",
    "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-1234", "https://api.github.com/advisories?cve_id=CVE-2024-1234"])
def test_pages_of_the_source_are_trusted(url):
    assert is_trusted(url)


@pytest.mark.parametrize("url", [
    "https://github.com/owasp/cheatsheetseries/issues/1", "https://github.com/projectdiscovery/nuclei/pull/1", "https://github.com/projectdiscovery/nuclei/discussions/1",
    "https://github.com/owasp/x/wiki", "https://github.com/owasp/x/%69ssues/1", "https://github.com/owasp/x/commit/0123456789abcdef",
    "https://github.com/owasp/x/blob/0123456789abcdef0123456789abcdef01234567/a.md", "https://raw.githubusercontent.com/owasp/x/0123456789abcdef/a.md",
    "https://raw.githubusercontent.com/owasp/x/refs/pull/1/head/a.md", "https://learn.microsoft.com/en-us/answers/questions/1/x", "https://learn.microsoft.com/en-us/%61nswers/1",
    "https://forum.portswigger.net/x", "https://discuss.kubernetes.io/", "https://datatracker.ietf.org/doc/draft-someone-00/", "https://x@nvd.nist.gov/", "https://nvd.nist.gov:8443/",
    "https://nvd.nist.gov/?note=text-from-a-target", "https://api.github.com/advisories?cve_id=whatever"])
def test_pages_anyone_can_write_are_not(url):
    assert not is_trusted(url)
