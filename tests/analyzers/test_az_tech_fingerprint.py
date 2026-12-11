"""Passive technology fingerprinting: rules, matching, implication and signals."""
import re
import time

import pytest

from raven.analyzers import tech_fingerprint as tf
from raven.analyzers.base import Signal
from raven.analyzers.tech_fingerprint import (
    CATEGORIES,
    MAX_BODY_CHARS,
    RULES,
    Rule,
    Technology,
    fingerprint,
    implied,
    to_signals,
)


def _by_name(technologies):
    return {tech.name: tech for tech in technologies}


def _names(technologies):
    return [tech.name for tech in technologies]


# (expected name, expected version or None, fingerprint keyword arguments)
SAMPLES = [
    # web servers
    ("nginx", "1.18.0", dict(headers={"Server": "nginx/1.18.0 (Ubuntu)"})),
    ("nginx", None, dict(headers={"server": "nginx"})),
    ("nginx", "1.24.0", dict(headers={}, body="<hr><center>nginx/1.24.0</center>")),
    ("OpenResty", "1.21.4.1", dict(headers={"Server": "openresty/1.21.4.1"})),
    ("Apache HTTP Server", "2.4.41", dict(headers={"Server": "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"})),
    ("OpenSSL", "1.1.1f", dict(headers={"Server": "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"})),
    ("Apache HTTP Server", "2.4.57", dict(
        headers={}, body="<address>Apache/2.4.57 (Debian) Server at example.test Port 443</address>")),
    ("Microsoft IIS", "10.0", dict(headers={"Server": "Microsoft-IIS/10.0"})),
    ("Microsoft HTTPAPI", "2.0", dict(headers={"Server": "Microsoft-HTTPAPI/2.0"})),
    ("Caddy", None, dict(headers={"Server": "Caddy"})),
    ("Envoy", None, dict(headers={"server": "envoy", "x-envoy-upstream-service-time": "3"})),
    ("Kestrel", None, dict(headers={"Server": "Kestrel"})),
    ("gunicorn", "20.1.0", dict(headers={"Server": "gunicorn/20.1.0"})),
    ("Uvicorn", None, dict(headers={"server": "uvicorn"})),
    ("Tornado", "6.3.3", dict(headers={"Server": "TornadoServer/6.3.3"})),
    ("Werkzeug", "2.3.7", dict(headers={"Server": "Werkzeug/2.3.7 Python/3.11.4"})),
    ("Python", "3.11.4", dict(headers={"Server": "Werkzeug/2.3.7 Python/3.11.4"})),
    ("Apache Tomcat", None, dict(headers={"Server": "Apache-Coyote/1.1"})),
    ("Apache Tomcat", "9.0.65", dict(headers={}, body="<hr class=\"line\" /><h3>Apache Tomcat/9.0.65</h3>")),
    ("Jetty", "9.4.43", dict(headers={"Server": "Jetty(9.4.43.v20210629)"})),
    ("LiteSpeed", None, dict(headers={"Server": "LiteSpeed"})),
    ("lighttpd", "1.4.59", dict(headers={"Server": "lighttpd/1.4.59"})),
    ("WEBrick", "1.7.0", dict(headers={"Server": "WEBrick/1.7.0 (Ruby/3.0.2/2021-07-07)"})),
    ("Ruby", "3.0.2", dict(headers={"Server": "WEBrick/1.7.0 (Ruby/3.0.2/2021-07-07)"})),
    ("Phusion Passenger", None, dict(headers={"X-Powered-By": "Phusion Passenger(R) 6.0.18"})),
    # languages
    ("PHP", "8.1.2", dict(headers={"X-Powered-By": "PHP/8.1.2-1ubuntu2.14"})),
    ("PHP", None, dict(headers={}, cookies={"PHPSESSID": "x"})),
    ("PHP", None, dict(headers={}, url="https://example.test/index.php?id=1")),
    ("Java", None, dict(headers={"Set-Cookie": "JSESSIONID=0123ABCD; Path=/; HttpOnly"})),
    ("Classic ASP", None, dict(headers={}, cookies=["ASPSESSIONIDQQBSRCTB"])),
    ("Adobe ColdFusion", None, dict(headers={}, cookies=["CFID", "CFTOKEN"])),
    # frameworks
    ("ASP.NET", "4.0.30319", dict(headers={"X-AspNet-Version": "4.0.30319", "X-Powered-By": "ASP.NET"})),
    ("ASP.NET", None, dict(headers={}, body='<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEP" />')),
    ("ASP.NET MVC", "5.2", dict(headers={"X-AspNetMvc-Version": "5.2"})),
    ("Blazor", None, dict(headers={}, body='<script src="_framework/blazor.webassembly.js"></script>')),
    ("Telerik UI for ASP.NET AJAX", "2019.3.1023.45", dict(
        headers={}, body='src="/Telerik.Web.UI.WebResource.axd?_TSM_CombinedScripts_=%3b%3bTelerik.Web.UI,'
                         '+Version%3d2019.3.1023.45,+Culture%3dneutral"')),
    ("Express", None, dict(headers={"X-Powered-By": "Express"})),
    ("Express", None, dict(headers={}, body="<body>\n<pre>Cannot GET /nope</pre>\n</body>")),
    ("Next.js", None, dict(headers={"X-Powered-By": "Next.js"})),
    ("Next.js", None, dict(headers={}, body='<script id="__NEXT_DATA__" type="application/json">{}</script>')),
    ("Nuxt", None, dict(headers={}, body='<div id="__nuxt"></div><script>window.__NUXT__={}</script>')),
    ("Gatsby", "5.12.4", dict(headers={}, body='<meta name="generator" content="Gatsby 5.12.4"/>')),
    ("Astro", "4.0.3", dict(headers={}, body='<meta name="generator" content="Astro v4.0.3">')),
    ("SvelteKit", None, dict(headers={}, body='<link href="/_app/immutable/assets/0.abc.css" rel="stylesheet">')),
    ("Laravel", None, dict(headers={"Set-Cookie": ["XSRF-TOKEN=a; path=/", "laravel_session=b; path=/"]})),
    ("Laravel Ignition", None, dict(headers={}, body="at Spatie\\LaravelIgnition\\ ... spatie\\laravel-ignition")),
    ("Symfony Profiler", None, dict(headers={"X-Debug-Token": "a1b2c3", "X-Debug-Token-Link": "/_profiler/a1b2c3"})),
    ("CodeIgniter", None, dict(headers={}, cookies="ci_session=abc; other=1")),
    ("Django", None, dict(headers={}, body="<input type='hidden' name='csrfmiddlewaretoken' value='x'>")),
    ("Django", "4.2.1", dict(headers={}, body="<th>Django Version:</th>\n      <td>4.2.1</td>")),
    ("Django debug page", None, dict(
        headers={}, body="You're seeing this error because you have <code>DEBUG = True</code> in your settings")),
    ("Django admin", None, dict(headers={}, body="<title>Log in | Django site admin</title>")),
    ("Flask", None, dict(headers={"Server": "Werkzeug/2.3.7 Python/3.11.4"})),
    ("Werkzeug debugger", None, dict(headers={}, body="<title>KeyError: 'x' // Werkzeug Debugger</title>")),
    ("FastAPI", None, dict(headers={}, body="<title>FastAPI - Swagger UI</title>")),
    ("Ruby on Rails", None, dict(
        headers={}, body='<meta name="csrf-param" content="authenticity_token" />')),
    ("Rails error page", None, dict(headers={}, body="<title>Action Controller: Exception caught</title>")),
    ("Spring Boot", None, dict(
        headers={}, body="<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit "
                         "mapping for /error, so you are seeing this as a fallback.</p>")),
    ("Spring Boot", None, dict(
        headers={}, body='{"timestamp":"2026-01-02T03:04:05.678+00:00","status":404,"error":"Not Found",'
                         '"path":"/nope"}')),
    ("Spring Boot Actuator", None, dict(
        headers={}, body='{"_links":{"self":{"href":"https://example.test/actuator","templated":false}}}')),
    ("JavaServer Faces", None, dict(
        headers={}, body='<input type="hidden" name="javax.faces.ViewState" value="x" />')),
    ("Apollo Server", None, dict(
        headers={}, body='{"errors":[{"message":"x","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}')),
    # cms
    ("WordPress", "6.4.2", dict(headers={}, body='<meta name="generator" content="WordPress 6.4.2" />')),
    ("WordPress", "6.3.1", dict(
        headers={}, body="<link rel='stylesheet' href='https://example.test/wp-includes/css/dist/"
                         "block-library/style.min.css?ver=6.3.1' media='all' />")),
    ("WordPress", None, dict(headers={"Link": '<https://example.test/wp-json/>; rel="https://api.w.org/"'})),
    ("WordPress", None, dict(headers={}, url="https://example.test/wp-login.php")),
    ("Drupal", "10", dict(headers={"X-Generator": "Drupal 10 (https://www.drupal.org)"})),
    ("Drupal", None, dict(headers={"X-Drupal-Cache": "HIT"})),
    ("Joomla", None, dict(
        headers={}, body='<meta name="generator" content="Joomla! - Open Source Content Management" />')),
    ("TYPO3", None, dict(headers={}, body='<meta name="generator" content="TYPO3 CMS">')),
    ("MediaWiki", "1.39.4", dict(headers={}, body='<meta name="generator" content="MediaWiki 1.39.4"/>')),
    ("Ghost", "5.71", dict(headers={}, body='<meta name="generator" content="Ghost 5.71">')),
    ("Adobe Experience Manager", None, dict(
        headers={}, body='<link rel="stylesheet" href="/etc.clientlibs/site/clientlibs/base.min.css">')),
    ("Microsoft SharePoint", "16.0.0.24322", dict(headers={"MicrosoftSharePointTeamServices": "16.0.0.24322"})),
    ("Umbraco", None, dict(headers={}, url="https://example.test/umbraco")),
    # ecommerce
    ("WooCommerce", "8.3.1", dict(headers={}, body='<meta name="generator" content="WooCommerce 8.3.1" />')),
    ("Magento", None, dict(headers={}, body='<script type="text/x-magento-init">{"*":{}}</script>')),
    ("Shopify", None, dict(headers={"X-ShopId": "12345", "X-Shopify-Stage": "production"})),
    ("PrestaShop", None, dict(headers={"Powered-By": "PrestaShop"})),
    ("Salesforce Commerce Cloud", None, dict(headers={}, cookies={"dwsid": "x"})),
    ("Stripe.js", None, dict(headers={}, body='<script src="https://js.stripe.com/v3/"></script>')),
    # cdn
    ("Cloudflare", None, dict(headers={"Server": "cloudflare", "CF-RAY": "8a1b2c3d4e5f-FRA"})),
    ("Akamai", None, dict(headers={"Server": "AkamaiGHost"})),
    ("Akamai", None, dict(headers={}, cookies=["_abck", "bm_sv"])),
    ("Fastly", None, dict(headers={"X-Served-By": "cache-fra-eddf8230040-FRA", "X-Timer": "S1700000000.123456,VS0,VE1"})),
    ("Amazon CloudFront", None, dict(headers={"X-Amz-Cf-Id": "abc==", "Via": "1.1 d1.cloudfront.net (CloudFront)"})),
    ("Imperva", None, dict(headers={}, cookies=["visid_incap_123456", "incap_ses_1_123456"])),
    ("Varnish", None, dict(headers={"X-Varnish": "123 456", "Via": "1.1 varnish (Varnish/6.0)"})),
    ("Polyfill.io", None, dict(headers={}, body='<script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script>')),
    # cloud
    ("Amazon S3", None, dict(headers={"Server": "AmazonS3", "x-amz-request-id": "A1"})),
    ("AWS Elastic Load Balancing", "2.0", dict(headers={"Server": "awselb/2.0"})),
    ("AWS Elastic Load Balancing", None, dict(headers={"Set-Cookie": "AWSALB=xyz; Expires=Thu"})),
    ("Microsoft Azure", None, dict(headers={}, cookies=["ARRAffinity", "ARRAffinitySameSite"])),
    ("Azure Blob Storage", "1.0", dict(headers={"Server": "Windows-Azure-Blob/1.0 Microsoft-HTTPAPI/2.0"})),
    ("Google Cloud", None, dict(headers={"Server": "Google Frontend", "X-Cloud-Trace-Context": "abc/1"})),
    ("Google Cloud Storage", None, dict(headers={"x-goog-generation": "1", "x-goog-hash": "crc32c=AAAA=="})),
    ("Firebase", "10.7.1", dict(
        headers={}, body='<script src="https://www.gstatic.com/firebasejs/10.7.1/firebase-app.js"></script>')),
    ("Vercel", None, dict(headers={"Server": "Vercel", "X-Vercel-Id": "fra1::abc"})),
    ("Netlify", None, dict(headers={"Server": "Netlify", "X-Nf-Request-Id": "01H"})),
    ("Heroku", None, dict(headers={"Via": "1.1 vegur"})),
    ("GitHub Pages", None, dict(headers={"Server": "GitHub.com"})),
    # api gateways
    ("Kong", "3.4.2", dict(headers={"Via": "kong/3.4.2", "X-Kong-Proxy-Latency": "1"})),
    ("Kong", None, dict(headers={}, body='{\n  "message":"no Route matched with those values"\n}')),
    ("Apigee", None, dict(
        headers={}, body='{"fault":{"faultstring":"Invalid ApiKey","detail":{"errorcode":'
                         '"oauth.v2.InvalidApiKey"}}}')),
    ("Amazon API Gateway", None, dict(headers={"x-amz-apigw-id": "AbCdEf="})),
    ("Azure API Management", None, dict(
        headers={}, body='{ "statusCode": 401, "message": "Access denied due to missing subscription key." }')),
    ("Hasura", None, dict(
        headers={}, body='{"errors":[{"message":"x","extensions":{"path":"$.selectionSet.a","code":'
                         '"validation-failed"}}]}')),
    # auth
    ("Keycloak", None, dict(headers={}, url="https://sso.example.test/realms/master/protocol/openid-connect/auth")),
    ("Keycloak", None, dict(headers={}, cookies=["KC_RESTART", "AUTH_SESSION_ID"])),
    ("Okta", None, dict(headers={}, body='<script src="https://ok12static.oktacdn.com/assets/js/sdk.js"></script>')),
    ("Auth0", None, dict(headers={}, body='<script src="https://cdn.auth0.com/js/auth0/9.20/auth0.min.js">')),
    ("Microsoft Entra ID", None, dict(
        headers={}, body='href="https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x"')),
    ("Amazon Cognito", None, dict(headers={}, body='"https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_Ab"')),
    ("NextAuth.js", None, dict(headers={}, cookies=["__Secure-next-auth.session-token"])),
    # database and admin interfaces
    ("phpMyAdmin", "5.2.1", dict(
        headers={}, body='<title>phpMyAdmin</title><script>CommonParams.setAll({PMA_VERSION:"5.2.1"});</script>')),
    ("Adminer", "4.8.1", dict(
        headers={}, body='<title>Login - Adminer</title><h1>Adminer <span class="version">4.8.1</span></h1>')),
    ("pgAdmin", None, dict(headers={}, body="<title>pgAdmin 4</title>")),
    ("Kibana", "8.11.1", dict(headers={"kbn-name": "kibana", "kbn-version": "8.11.1"})),
    ("Elasticsearch", "8.11.1", dict(
        headers={}, body='{\n "name" : "n1",\n "cluster_name" : "c",\n "cluster_uuid" : "abcDEF",\n '
                         '"version" : {\n  "number" : "8.11.1",\n  "build_flavor" : "default"\n },\n '
                         '"tagline" : "You Know, for Search"\n}')),
    ("Apache CouchDB", "3.3.2", dict(headers={}, body='{"couchdb":"Welcome","version":"3.3.2","git_sha":"11a"}')),
    ("Grafana", "10.2.2", dict(
        headers={}, body='<script>window.grafanaBootData = {settings: {"buildInfo":{"buildstamp":1,'
                         '"commit":"abc","version":"10.2.2"}}}</script>')),
    ("Jenkins", "2.426.1", dict(headers={"X-Jenkins": "2.426.1", "X-Hudson": "1.395"})),
    ("GitLab", None, dict(headers={}, cookies=["_gitlab_session"])),
    ("Jira", "9.4.10", dict(
        headers={}, body='<meta name="application-name" content="JIRA" data-name="jira" data-version="9.4.10">')),
    ("Confluence", "7.19.16", dict(
        headers={}, body='<meta name="confluence-base-url" content="https://wiki.example.test">'
                         '<meta name="ajs-version-number" content="7.19.16">')),
    ("JFrog Artifactory", "7.71.4", dict(headers={"X-JFrog-Version": "Artifactory/7.71.4 77104900"})),
    ("Outlook Web App", "15.2.1258.28", dict(headers={"X-OWA-Version": "15.2.1258.28"})),
    ("F5 BIG-IP", None, dict(headers={"Set-Cookie": "BIGipServerpool_web=167772170.20480.0000; path=/"})),
    ("Palo Alto GlobalProtect", None, dict(headers={}, url="https://vpn.example.test/global-protect/login.esp")),
    # developer tooling
    ("GraphQL", None, dict(headers={}, body='{"data":{"__schema":{"queryType":{"name":"Query"}}}}')),
    ("GraphQL", None, dict(headers={}, url="https://api.example.test/graphql")),
    ("GraphiQL", None, dict(headers={}, body="<title>GraphiQL</title>")),
    ("GraphQL Playground", None, dict(headers={}, body="<title>GraphQL Playground</title>")),
    ("Swagger UI", "5.10.3", dict(
        headers={}, body='<div id="swagger-ui"></div><script src="https://unpkg.com/swagger-ui-dist@5.10.3/'
                         'swagger-ui-bundle.js"></script>')),
    ("OpenAPI document", None, dict(headers={}, body='{"openapi":"3.0.1","info":{"title":"x"}}')),
    ("phpinfo", "8.2.12", dict(
        headers={}, body='<title>phpinfo()</title><h1 class="p">PHP Version 8.2.12</h1>')),
    ("Apache server-status", None, dict(headers={}, body="<h1>Apache Server Status for example.test</h1>")),
    ("Webpack", None, dict(headers={}, body="(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{}])")),
    # javascript libraries
    ("jQuery", "3.6.0", dict(headers={}, body='<script src="/static/js/jquery-3.6.0.min.js"></script>')),
    ("jQuery", "1.12.4", dict(
        headers={}, body='<script src="https://ajax.googleapis.com/ajax/libs/jquery/1.12.4/jquery.min.js">')),
    ("jQuery", "2.2.4", dict(headers={}, body="/*! jQuery v2.2.4 | (c) jQuery Foundation | jquery.org/license */")),
    ("jQuery", "3.7.1", dict(
        headers={}, body='<script src="https://example.test/wp-includes/js/jquery/jquery.min.js?ver=3.7.1">')),
    ("jQuery UI", "1.13.2", dict(headers={}, body='<script src="/js/jquery-ui-1.13.2.min.js"></script>')),
    ("Bootstrap", "5.3.2", dict(
        headers={}, body='<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" '
                         'rel="stylesheet">')),
    ("Bootstrap", "3.4.1", dict(headers={}, body="/*!\n * Bootstrap v3.4.1 (https://getbootstrap.com/)\n */")),
    ("React", "18.2.0", dict(
        headers={}, body='<script src="https://unpkg.com/react@18.2.0/umd/react.production.min.js"></script>')),
    ("React", None, dict(headers={}, body='<div id="root" data-reactroot="">')),
    ("Vue.js", "3.3.4", dict(headers={}, body='<script src="https://unpkg.com/vue@3.3.4/dist/vue.global.js">')),
    ("Vue.js", None, dict(headers={}, body='<div data-v-7ba5bd90 class="x">')),
    ("Angular", "17.0.3", dict(headers={}, body='<app-root _nghost-ng-c123 ng-version="17.0.3"></app-root>')),
    ("AngularJS", "1.8.2", dict(
        headers={}, body='<script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js">')),
    ("Svelte", None, dict(headers={}, body='<div class="card svelte-1a2b3c4">')),
    ("Lodash", "4.17.21", dict(
        headers={}, body='<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"></script>')),
    ("Moment.js", "2.29.4", dict(
        headers={}, body='<script src="https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.4/moment.min.js">')),
    ("Font Awesome", "6.4.0", dict(
        headers={}, body='<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/'
                         '6.4.0/css/all.min.css">')),
    ("htmx", "1.9.9", dict(headers={}, body='<script src="https://unpkg.com/htmx.org@1.9.9"></script>')),
    # analytics
    ("Google Analytics", None, dict(
        headers={}, body='<script async src="https://www.googletagmanager.com/gtag/js?id=G-AB12CD34EF"></script>')),
    ("Google Tag Manager", None, dict(
        headers={}, body='<iframe src="https://www.googletagmanager.com/ns.html?id=GTM-AB12CD" height="0">')),
    ("Sentry", "7.80.1", dict(
        headers={}, body='<script src="https://browser.sentry-cdn.com/7.80.1/bundle.min.js"></script>')),
    ("Hotjar", None, dict(headers={}, body="a.src='https://static.hotjar.com/c/hotjar-'+h._hjSettings.hjid")),
    ("New Relic", None, dict(headers={}, body="window.NREUM||(NREUM={});NREUM.info = {\"beacon\":\"bam\"}")),
    ("Matomo", None, dict(headers={}, cookies=["_pk_id.1.1fff"])),
    ("Meta Pixel", None, dict(headers={}, cookies=["_fbp"])),
]


@pytest.mark.parametrize("name,version,kwargs", SAMPLES, ids=[f"{i}-{s[0]}" for i, s in enumerate(SAMPLES)])
def test_sample_is_recognised(name, version, kwargs):
    found = _by_name(fingerprint(**kwargs))
    assert name in found, sorted(found)
    tech = found[name]
    assert tech.version == version
    assert tech.category in CATEGORIES
    assert 0.0 < tech.confidence <= 0.99
    assert tech.evidence and all(len(item) <= 120 for item in tech.evidence)


# ------------------------------------------------------------------ rule set

def test_rule_set_is_large_and_names_are_unique():
    names = [rule.name for rule in RULES]
    assert len(names) >= 90
    assert len(set(names)) == len(names)
    assert len({name.lower() for name in names}) == len(names)


def test_every_category_has_rules():
    used = {rule.category for rule in RULES}
    assert used == set(CATEGORIES)


def test_every_rule_has_a_pattern_and_valid_review_kind():
    for rule in RULES:
        assert rule.patterns, rule.name
        assert rule.review in ("", "admin-ui", "debug")


def test_named_technologies_from_the_brief_are_covered():
    names = {rule.name for rule in RULES}
    wanted = {
        "nginx", "Apache HTTP Server", "Microsoft IIS", "Caddy", "Envoy", "Kestrel", "gunicorn", "Express",
        "Next.js", "Nuxt", "React", "Vue.js", "Angular", "Svelte", "jQuery", "Bootstrap", "WordPress",
        "Drupal", "Joomla", "Magento", "Shopify", "Laravel", "Symfony", "Django", "Flask", "Ruby on Rails",
        "Spring Boot", "ASP.NET", "PHP", "Apache Tomcat", "Jetty", "Cloudflare", "Akamai", "Fastly",
        "Amazon CloudFront", "Vercel", "Netlify", "Heroku", "AWS Elastic Load Balancing",
        "Amazon API Gateway", "Amazon S3", "Microsoft Azure", "Google Cloud", "Kong", "Apigee",
        "Apollo Server", "Hasura", "Swagger UI", "Grafana", "Kibana", "Jenkins", "GitLab", "Jira",
        "Confluence", "phpMyAdmin", "Adminer", "Keycloak", "Okta", "Auth0", "Firebase", "Stripe.js",
        "Google Analytics", "Google Tag Manager", "Sentry",
    }
    assert wanted <= names


def test_implied_targets_exist_and_no_rule_implies_itself():
    names = {rule.name for rule in RULES}
    for rule in RULES:
        assert set(rule.implies) <= names, rule.name
        assert rule.name not in rule.implies


def test_patterns_use_bounded_quantifiers_only():
    for rule in RULES:
        for pattern in rule.patterns:
            bare = re.sub(r"\\.", "", pattern.regex)
            assert "*" not in bare and "+" not in bare, (rule.name, pattern.regex)
            assert not re.search(r"\{\d+,\}", bare), (rule.name, pattern.regex)


def test_patterns_are_lower_case():
    # Patterns run against lower-cased text, so an upper-case literal could never match.
    for rule in RULES:
        for pattern in rule.patterns:
            bare = re.sub(r"\\.", "", pattern.regex.replace("(?P<version>", "(?<version>"))
            assert not re.search(r"[A-Z]", bare), (rule.name, pattern.regex)
            assert pattern.header == pattern.header.lower()


def test_version_placeholder_is_expanded_everywhere():
    for rule in RULES:
        for pattern in rule.patterns:
            assert "<V>" not in pattern.regex
            if pattern.compiled is not None:
                assert set(pattern.compiled.groupindex) <= {"version"}


def test_required_literal_extraction():
    literal = tf._required_literal
    assert literal(r"<center>nginx(?:/\d{1,4})?</center>") == "<center>nginx"
    assert literal(r"abc|defgh") == ""
    assert literal(r"colou?r of things") == "r of things"
    assert literal(r"a{2,3}bcdef") == "bcdef"
    assert literal(r"x\.y\.z[abc]{1,5}tail") == "x.y.z"
    assert literal(r"(?:only|groups)") == ""
    assert literal(r"\bword\b") == "word"
    assert literal(r"ab") == ""
    assert literal(r"back\\{1,2}slash") == "slash"


def test_required_literal_is_sound_on_all_samples():
    # Whenever a pattern matches a text, the pre-check literal must be in that text.
    texts = []
    for _name, _version, kwargs in SAMPLES:
        texts.append(str(kwargs.get("body", "")).lower())
        texts.append(str(kwargs.get("url", "")).lower())
        headers = kwargs.get("headers") or {}
        for value in headers.values():
            texts.extend(str(v).lower() for v in (value if isinstance(value, list) else [value]))
    for rule in RULES:
        for pattern in rule.patterns:
            if pattern.compiled is None or not pattern.literal:
                continue
            for text in texts:
                if pattern.compiled.search(text):
                    assert pattern.literal in text, (rule.name, pattern.regex)


def test_rule_rejects_bad_definitions():
    with pytest.raises(ValueError):
        Rule("X", "not-a-category", body=("abc",))
    with pytest.raises(ValueError):
        Rule("X", "other", body=("abc",), review="critical")
    with pytest.raises(ValueError):
        Rule("", "other", body=("abc",))
    with pytest.raises(ValueError):
        Rule("X", "other", body=("",))
    with pytest.raises(re.error):
        Rule("X", "other", body=("(unclosed",))


# ---------------------------------------------------------------- input forms

def test_headers_accept_mapping_pairs_and_raw_block():
    as_mapping = fingerprint({"Server": "nginx/1.25.3"})
    as_pairs = fingerprint([("Server", "nginx/1.25.3")])
    as_block = fingerprint("HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/html\r\n")
    as_bytes = fingerprint(b"Server: nginx/1.25.3\r\n")
    expected = [("nginx", "1.25.3")]
    for result in (as_mapping, as_pairs, as_block, as_bytes):
        assert [(t.name, t.version) for t in result] == expected


def test_header_names_are_case_insensitive_and_values_may_be_lists():
    found = _by_name(fingerprint({"SERVER": ["cloudflare"], "x-POWERED-by": ["PHP/7.4.33", "Express"]}))
    assert found["PHP"].version == "7.4.33"
    assert {"Cloudflare", "Express"} <= set(found)


def test_bytes_body_and_bytes_header_values():
    found = _by_name(fingerprint({b"Server": b"Apache/2.4.58"}, b"<h1>Whitelabel Error Page</h1>"))
    assert found["Apache HTTP Server"].version == "2.4.58"
    assert "Spring Boot" in found


def test_cookie_names_come_from_argument_and_set_cookie_headers():
    from_arg_map = _names(fingerprint({}, cookies={"laravel_session": "v"}))
    from_arg_list = _names(fingerprint({}, cookies=["laravel_session"]))
    from_arg_pairs = _names(fingerprint({}, cookies=[("laravel_session", "v")]))
    from_arg_string = _names(fingerprint({}, cookies="a=1; laravel_session=v"))
    from_header = _names(fingerprint({"Set-Cookie": "laravel_session=v; Path=/; HttpOnly"}))
    from_request = _names(fingerprint({"Cookie": "a=1; laravel_session=v"}))
    for names in (from_arg_map, from_arg_list, from_arg_pairs, from_arg_string, from_header, from_request):
        assert names == ["Laravel"]


def test_empty_and_none_input_yield_nothing():
    assert fingerprint({}) == []
    assert fingerprint(None) == []
    assert fingerprint(None, None, url=None, cookies=None) == []
    assert fingerprint({}, "", url="", cookies={}) == []


def test_plain_page_yields_nothing():
    body = "<html><head><title>Hello</title></head><body><p>Just text about apache helicopters.</p></body></html>"
    assert fingerprint({"Content-Type": "text/html", "Date": "Fri, 11 Dec 2026 10:00:00 GMT"}, body) == []


# ------------------------------------------------------------- precision

def test_tomcat_server_header_is_not_apache_httpd():
    for value in ("Apache-Coyote/1.1", "Apache Tomcat/9.0.65"):
        names = _names(fingerprint({"Server": value}))
        assert "Apache Tomcat" in names and "Apache HTTP Server" not in names


def test_lookalike_script_names_are_not_matched():
    body = (
        '<script src="/js/revue.js"></script><script src="/js/myjquery.cookie.js"></script>'
        '<script src="/js/preact.min.js"></script><script src="/js/vue-router.js"></script>'
        '<script src="/js/react-select.js"></script><script src="/js/unbootstrap.js"></script>'
    )
    assert fingerprint({}, body) == []


def test_data_src_and_inline_text_are_not_script_urls():
    body = '<script data-src="/js/jquery-3.6.0.min.js"></script><p>we removed jquery-1.2.3.min.js last year</p>'
    assert "jQuery" not in _names(fingerprint({}, body))


def test_meta_generator_with_reversed_attributes_and_single_quotes():
    found = _by_name(fingerprint({}, "<META CONTENT='WordPress 5.8.3' NAME='generator'>"))
    assert found["WordPress"].version == "5.8.3"


def test_other_meta_tags_are_not_generators():
    assert fingerprint({}, '<meta name="description" content="WordPress 6.4.2 tips">') == []


def test_wordpress_version_ignores_plugin_asset_versions():
    body = "<link href='https://example.test/wp-content/plugins/forms/style.css?ver=9.9.9' rel='stylesheet'>"
    found = _by_name(fingerprint({}, body))
    assert found["WordPress"].version is None


def test_version_comes_from_strongest_evidence():
    body = '<meta name="generator" content="WordPress 6.4.2"><link href="/wp-includes/css/a.css?ver=6.1.0">'
    assert _by_name(fingerprint({}, body))["WordPress"].version == "6.4.2"


def test_prerelease_version_suffix_is_kept_but_file_suffix_is_not():
    found = _by_name(fingerprint({}, '<script src="/a/jquery-3.0.0-beta1.js"></script>'))
    assert found["jQuery"].version == "3.0.0-beta1"
    found = _by_name(fingerprint({}, '<script src="/a/jquery-3.5.1.slim.min.js"></script>'))
    assert found["jQuery"].version == "3.5.1"


def test_confidence_grows_with_independent_evidence():
    one = _by_name(fingerprint({"Server": "cloudflare"}))["Cloudflare"]
    two = _by_name(fingerprint({"Server": "cloudflare", "CF-RAY": "1-FRA"}))["Cloudflare"]
    three = _by_name(fingerprint({"Server": "cloudflare", "CF-RAY": "1-FRA"}, cookies=["__cf_bm"]))["Cloudflare"]
    assert one.confidence < two.confidence <= three.confidence <= 0.99
    assert len(three.evidence) == 3


def test_weak_hint_has_low_confidence():
    found = _by_name(fingerprint({}, cookies=["XSRF-TOKEN"]))
    assert found["Laravel"].confidence <= 0.3


def test_case_of_evidence_and_version_is_preserved():
    tech = _by_name(fingerprint({"Server": "Jetty(9.4.43.v20210629)"}))["Jetty"]
    assert tech.evidence == ["header server: Jetty(9.4.43"]


def test_body_is_cut_at_512_kb():
    marker = "<h1>Whitelabel Error Page</h1>"
    inside = "a" * (MAX_BODY_CHARS - len(marker)) + marker
    outside = "a" * MAX_BODY_CHARS + marker
    assert _names(fingerprint({}, inside)) == ["Spring Boot"]
    assert fingerprint({}, outside) == []


def test_non_ascii_body_keeps_offsets_aligned():
    # U+0130 lower-cases to two characters; evidence must still be cut from the right place.
    body = "İ" * 50 + '<script src="/js/jQuery-3.6.4.min.js"></script>'
    tech = _by_name(fingerprint({}, body))["jQuery"]
    assert tech.version == "3.6.4"
    assert tech.evidence == ["asset url: jQuery-3.6.4.min.js"]


# ----------------------------------------------------------------- redaction

def test_cookie_values_never_reach_output():
    secret = "eyJpdiI6IlNFQ1JFVC1DT09LSUUtVkFMVUUtMTIzNDU2Nzg5MCJ9"
    result = fingerprint(
        {"Set-Cookie": [f"laravel_session={secret}; path=/; httponly", f"PHPSESSID={secret}"],
         "Cookie": f"JSESSIONID={secret}"},
        cookies={"csrftoken": secret},
    )
    assert {"Laravel", "PHP", "Java", "Django"} <= set(_names(result))
    dumped = repr([tech.to_dict() for tech in result]) + repr([s.to_dict() for s in to_signals(result)])
    assert secret not in dumped
    assert secret[:12] not in dumped


def test_opaque_tokens_inside_matched_text_are_masked():
    token = "sk_" "live_0123456789abcdefABCDEF0123456789"
    body = f"<link href='https://example.test/wp-includes/css/{token}/style.css?ver=6.4.2' rel='stylesheet'>"
    result = fingerprint({}, body)
    tech = _by_name(result)["WordPress"]
    assert tech.version == "6.4.2"
    dumped = repr([t.to_dict() for t in result]) + repr([s.to_dict() for s in to_signals(result)])
    assert token not in dumped
    assert "redacted" in dumped


def test_secret_next_to_a_match_is_not_copied_into_evidence():
    secret = "pk_" "live_51Habcdefghijklmnopqrstuvwxyz0123456789"
    body = f'<script src="https://js.stripe.com/v3/?key={secret}"></script>'
    result = fingerprint({"Server": f"nginx/1.20.1 token={secret}"}, body, url=f"https://example.test/a.php?k={secret}")
    assert {"Stripe.js", "nginx", "PHP"} <= set(_names(result))
    assert secret not in repr([t.to_dict() for t in result])
    assert secret not in repr([s.to_dict() for s in to_signals(implied(result))])


# ---------------------------------------------------------------- hostile input

class _Explodes:
    def __str__(self):
        raise RuntimeError("hostile __str__")


@pytest.mark.parametrize("headers", [
    42,
    object(),
    [1, 2, 3],
    [("only-one",)],
    [("a", "b", "c")],
    {"Server": None},
    {None: "nginx"},
    {"Server": _Explodes()},
    {"Server": [_Explodes(), "nginx/1.2.3"]},
    {"": "x", "   ": "y"},
    "no colon here\r\n\r\n",
    "\x00\x01\x02: \xff\xfe",
])
def test_malformed_headers_do_not_raise(headers):
    result = fingerprint(headers, "<p>hi</p>", url="::::", cookies=3.14)
    assert isinstance(result, list)
    assert all(isinstance(tech, Technology) for tech in result)


@pytest.mark.parametrize("body", [
    "<",
    "<script",
    "<script src=",
    "<script src=\"",
    "<meta name=generator content=",
    "<meta name='generator' content='",
    "\x00" * 1000,
    "<script src='a\nb'></script>",
    b"\xff\xfe\x00<script src=\x80>",
    12345,
    ["not", "text"],
])
def test_malformed_bodies_do_not_raise(body):
    assert isinstance(fingerprint({}, body), list)


def test_hostile_cookie_argument_does_not_raise():
    assert fingerprint({}, cookies=[None, 1, ("x",), (), _Explodes(), b"PHPSESSID"]) != []
    assert fingerprint({}, cookies=object()) == []


def test_oversized_header_and_cookie_sets_are_bounded():
    headers = [(f"x-header-{i}", "v") for i in range(5000)] + [("Server", "nginx/1.2.3")]
    assert fingerprint(headers) == []          # only the first 200 headers are read
    cookies = [f"c{i}" for i in range(5000)] + ["PHPSESSID"]
    assert fingerprint({}, cookies=cookies) == []
    huge = {"Server": "nginx/1.2.3 " + "A" * 5_000_000}
    assert _by_name(fingerprint(huge))["nginx"].version == "1.2.3"


def test_control_characters_and_newlines_do_not_reach_evidence():
    body = "<script src='/js/jquery-3.6.0.min.js\r\nX-Injected: 1'></script>\x1b[31m<h1>Whitelabel Error Page</h1>"
    result = fingerprint({"Server": "nginx/1.2.3\r\nSet-Cookie: a=b"}, body)
    for tech in result:
        for item in tech.evidence:
            assert item.isprintable() and "\n" not in item and "\r" not in item
    for signal in to_signals(result):
        assert signal.evidence.isprintable()


def test_absurd_version_strings_are_bounded():
    result = _by_name(fingerprint({"Server": "nginx/" + "9" * 500 + "." + "1" * 500}))
    version = result["nginx"].version
    assert version is None or len(version) <= 32


@pytest.mark.parametrize("fragment", [
    "<script src=",
    "<meta name=generator content='",
    "/wp-includes/css/",
    "<title>",
    "<body class='",
    "class=\"svelte-",
    '{"timestamp":"',
    "\"' ",
    "<",
    "İ<script src='jquery-3.6.0.min.js'>",
])
def test_one_megabyte_hostile_body_is_fast(fragment):
    body = fragment * (1_000_000 // len(fragment) + 1)
    started = time.perf_counter()
    fingerprint({"Server": "nginx"}, body, url="https://example.test/")
    assert time.perf_counter() - started < 1.5


def test_body_built_from_every_literal_is_still_fast():
    literals = " ".join(p.literal for rule in RULES for p in rule.body if p.literal)
    body = literals * (1_000_000 // len(literals) + 1)
    started = time.perf_counter()
    fingerprint({}, body)
    assert time.perf_counter() - started < 1.9


# -------------------------------------------------------------- determinism

def test_output_is_deterministic_and_sorted_by_category_then_name():
    headers = {"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2", "CF-RAY": "1"}
    body = (
        '<meta name="generator" content="WordPress 6.4.2">'
        '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
        '<script src="https://www.googletagmanager.com/gtm.js?id=GTM-ABCD12"></script>'
    )
    first = [tech.to_dict() for tech in fingerprint(headers, body)]
    second = [tech.to_dict() for tech in fingerprint(dict(reversed(list(headers.items()))), body)]
    assert first == second
    ranks = [(CATEGORIES.index(item["category"]), item["name"].lower()) for item in first]
    assert ranks == sorted(ranks)
    assert [item["name"] for item in first] == [
        "nginx", "PHP", "WordPress", "Cloudflare", "jQuery", "Google Tag Manager"]


def test_fingerprint_does_not_mutate_its_input():
    headers = {"Server": ["nginx/1.18.0"]}
    cookies = {"PHPSESSID": "x"}
    fingerprint(headers, "<p>", cookies=cookies)
    assert headers == {"Server": ["nginx/1.18.0"]} and cookies == {"PHPSESSID": "x"}


# ---------------------------------------------------------------- Technology

def test_technology_to_dict_shape():
    tech = Technology("nginx", "web-server", "1.18.0", 0.9, ["header server: nginx/1.18.0"])
    assert tech.to_dict() == {
        "name": "nginx",
        "category": "web-server",
        "version": "1.18.0",
        "confidence": 0.9,
        "evidence": ["header server: nginx/1.18.0"],
    }
    assert Technology("X", "other").to_dict()["version"] is None


def test_technology_validates_and_bounds_fields():
    with pytest.raises(ValueError):
        Technology("X", "nonsense")
    with pytest.raises(ValueError):
        Technology("", "other")
    for bad in (-0.1, 1.5, "high", None, True):
        with pytest.raises(ValueError):
            Technology("X", "other", confidence=bad)
    tech = Technology("N" * 500, "other", "v" * 500, 1, ["e\n" * 500] * 50)
    assert len(tech.name) <= 80 and len(tech.version) <= 32
    assert len(tech.evidence) <= 6 and all(len(item) <= 120 and "\n" not in item for item in tech.evidence)
    assert Technology("X", "other", "", evidence="one line").to_dict() == {
        "name": "X", "category": "other", "version": None, "confidence": 0.5, "evidence": ["one line"]}
    assert Technology("X", "other", evidence=7).evidence == []


def test_to_dict_evidence_is_a_copy():
    tech = Technology("X", "other", evidence=["a"])
    tech.to_dict()["evidence"].append("b")
    assert tech.evidence == ["a"]


# ------------------------------------------------------------------- implied

def test_laravel_implies_php():
    direct = fingerprint({}, cookies=["laravel_session"])
    assert _names(direct) == ["Laravel"]
    full = _by_name(implied(direct))
    assert set(full) == {"Laravel", "PHP"}
    assert full["PHP"].category == "language" and full["PHP"].version is None
    assert full["PHP"].evidence == ["implied by Laravel"]
    assert full["PHP"].confidence == pytest.approx(full["Laravel"].confidence * 0.9, abs=1e-3)


def test_nextjs_implies_react_and_nodejs():
    full = _by_name(implied(fingerprint({"X-Powered-By": "Next.js"})))
    assert set(full) == {"Next.js", "React", "Node.js"}
    assert full["React"].category == "js-library" and full["Node.js"].category == "language"


def test_implication_is_transitive_and_decays():
    full = _by_name(implied([Technology("WooCommerce", "ecommerce", confidence=1.0)]))
    assert set(full) == {"WooCommerce", "WordPress", "PHP"}
    assert full["WordPress"].confidence == pytest.approx(0.9)
    assert full["PHP"].confidence == pytest.approx(0.81)
    assert full["PHP"].evidence == ["implied by WordPress"]


def test_observed_technology_is_not_replaced_by_an_implied_one():
    direct = fingerprint({"X-Powered-By": "PHP/8.2.0"}, cookies=["laravel_session"])
    full = _by_name(implied(direct))
    assert full["PHP"].version == "8.2.0"
    assert full["PHP"] is _by_name(direct)["PHP"]
    assert "implied by Laravel" not in full["PHP"].evidence


def test_implied_takes_best_source_and_lists_every_source():
    weak = Technology("Laravel", "framework", confidence=0.3)
    strong = Technology("WordPress", "cms", confidence=0.9)
    for order in ([weak, strong], [strong, weak]):
        php = _by_name(implied(order))["PHP"]
        assert php.confidence == pytest.approx(0.81)
        assert php.evidence == ["implied by WordPress", "implied by Laravel"]


def test_implied_leaves_input_untouched_and_handles_odd_input():
    direct = fingerprint({}, cookies=["laravel_session"])
    snapshot = [tech.to_dict() for tech in direct]
    implied(direct)
    assert [tech.to_dict() for tech in direct] == snapshot and len(direct) == 1
    assert implied([]) == [] and implied(None) == [] and implied("Laravel") == [] and implied(5) == []
    unknown = Technology("Homegrown CMS", "cms")
    assert implied([unknown, "junk", None]) == [unknown]


def test_implied_is_idempotent():
    once = implied(fingerprint({"X-Powered-By": "Next.js"}, cookies=["woocommerce_cart_hash"]))
    twice = implied(once)
    assert [tech.to_dict() for tech in once] == [tech.to_dict() for tech in twice]


def test_every_rule_can_be_expanded_without_looping():
    everything = [Technology(rule.name, rule.category, confidence=0.8) for rule in RULES]
    assert len(implied(everything)) == len(RULES)
    for rule in RULES:
        result = implied([Technology(rule.name, rule.category, confidence=0.8)])
        assert len(result) <= 6


# ------------------------------------------------------------------- signals

def test_signals_are_info_inventory_by_default():
    signals = to_signals(fingerprint({"Server": "cloudflare"}, '<div data-reactroot="">'))
    assert [s.title for s in signals] == ["Cloudflare observed", "React observed"]
    for signal in signals:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "tech_fingerprint" and signal.kind == "tech.detected"
        assert signal.severity == "info"
        assert signal.detail["review"] == ""


def test_admin_interface_gets_higher_review_priority():
    body = '<title>phpMyAdmin</title><input name="pma_username">'
    signal = to_signals(fingerprint({}, body))[0]
    assert signal.kind == "tech.admin-ui" and signal.severity == "low"
    assert signal.title == "phpMyAdmin management interface observed"
    assert signal.location == "database-ui:phpMyAdmin"


def test_debug_tooling_gets_higher_review_priority():
    signals = to_signals(fingerprint({}, "<title>Swagger UI</title>", url="https://example.test/docs"))
    assert [(s.kind, s.severity) for s in signals] == [("tech.debug-tooling", "low")]
    assert signals[0].title == "Swagger UI debug or developer tooling observed"


def test_server_side_version_disclosure_is_raised_but_library_version_is_not():
    result = fingerprint({"Server": "nginx/1.18.0"}, '<script src="/jquery-3.6.0.min.js"></script>')
    by_title = {s.title: s for s in to_signals(result)}
    assert by_title["nginx version 1.18.0 disclosed"].severity == "low"
    assert by_title["nginx version 1.18.0 disclosed"].kind == "tech.version-disclosed"
    assert by_title["jQuery 3.6.0 observed"].severity == "info"


def test_signal_titles_are_factual_not_verdicts():
    everything = [Technology(rule.name, rule.category, "1.2.3", 0.8, ["x"]) for rule in RULES]
    signals = to_signals(everything)
    assert len(signals) == len(RULES)
    for signal in signals:
        assert signal.severity in ("info", "low")
        assert "vulnerab" not in signal.title.lower() and "exploit" not in signal.title.lower()
        assert signal.title.endswith(("observed", "disclosed"))
        assert signal.references and all(ref.startswith("https://") for ref in signal.references)


def test_signals_are_sorted_by_review_priority_and_stable():
    result = implied(fingerprint(
        {"Server": "nginx/1.18.0", "CF-RAY": "1"},
        "<title>Grafana</title><div data-reactroot=''>",
        cookies=["laravel_session"],
    ))
    first = [s.to_dict() for s in to_signals(result)]
    second = [s.to_dict() for s in to_signals(list(reversed(result)))]
    assert first == second
    ranks = [s["severity"] for s in first]
    assert ranks == sorted(ranks, key=["low", "info"].index)


def test_signal_detail_carries_the_technology_and_serialises():
    import json

    signal = to_signals(fingerprint({"X-Jenkins": "2.426.1"}))[0]
    assert signal.detail["name"] == "Jenkins" and signal.detail["version"] == "2.426.1"
    assert signal.detail["review"] == "admin-ui"
    assert signal.confidence == pytest.approx(0.9)
    json.dumps(signal.to_dict())


def test_to_signals_handles_unknown_names_and_odd_input():
    custom = Technology("Homegrown CMS", "cms", "2.0", 0.4, ["manual note"])
    signal = to_signals([custom, None, "junk"])[0]
    assert signal.title == "Homegrown CMS version 2.0 disclosed" and signal.severity == "low"
    # A caller-made entry that reuses a rule name under another category keeps no review marker.
    renamed = to_signals([Technology("phpMyAdmin", "js-library")])[0]
    assert renamed.kind == "tech.detected"
    assert to_signals([]) == [] and to_signals(None) == [] and to_signals(7) == []


def test_module_exports():
    for name in tf.__all__:
        assert hasattr(tf, name)
    assert {"fingerprint", "implied", "to_signals", "Technology", "Rule", "RULES"} <= set(tf.__all__)
