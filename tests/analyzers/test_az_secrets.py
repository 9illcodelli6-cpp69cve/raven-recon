"""Secret scanner: formats, noise reduction, redaction, bounds and performance.

Every credential-shaped value below is assembled at runtime from a hash-derived
alphabet walk, so this file contains no literal that resembles a real secret.
"""
import base64
import hashlib
import json
import re
import string
import time
from pathlib import Path

import pytest

from raven.analyzers.base import MAX_EVIDENCE_CHARS, MAX_INPUT_CHARS, SEVERITIES, Signal
from raven.analyzers import secrets as mod
from raven.analyzers.secrets import (
    FINGERPRINT_CHARS,
    MAX_CANDIDATES_PER_RULE,
    MAX_MATCHES_PER_RULE,
    RULES,
    SecretRule,
    scan_secrets,
    shannon_entropy,
)

B62 = string.ascii_letters + string.digits
B64 = B62 + "+/"
B64URL = B62 + "_-"
HEX = "0123456789abcdef"
UPPER = string.ascii_uppercase + string.digits
DIGITS = "123456789"


def fake(n, alphabet=B62, tag="a"):
    """Deterministic pseudo-random text of ``n`` characters from ``alphabet``."""
    out = []
    counter = 0
    while len(out) < n:
        digest = hashlib.sha256(f"raven-fixture:{tag}:{counter}".encode()).digest()
        out.extend(alphabet[b % len(alphabet)] for b in digest)
        counter += 1
    return "".join(out[:n])


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(payload=None, header=None, tag="jwt"):
    header = {"alg": "HS256", "typ": "JWT"} if header is None else header
    payload = {"sub": "user-42", "iat": 1700000000} if payload is None else payload
    parts = [b64url(json.dumps(part, separators=(",", ":")).encode()) for part in (header, payload)]
    return ".".join(parts + [fake(43, B64URL, tag)])


def uuid(tag="u"):
    h = fake(32, HEX, tag)
    return "-".join((h[:8], h[8:12], h[12:16], h[16:20], h[20:]))


def gh(prefix_tail, tag="gh"):
    return "gh" + prefix_tail + fake(36, B62, tag)


def pem(label="RSA PRIVATE KEY", lines=6, tag="pem", newline="\n"):
    body = newline.join(fake(64, B64, f"{tag}{i}") for i in range(lines))
    text = f"-----BEGIN {label}-----{newline}{body}{newline}-----END {label}-----"
    return text, body


def _positive_cases():
    cases = {}

    def add(rule_id, secret, template="{s}"):
        cases[rule_id] = (template.replace("{s}", secret), secret)

    add("aws-access-key-id", "AK" + "IA" + fake(16, UPPER, "awsid"), 'accessKeyId:"{s}"')
    add("aws-secret-access-key", fake(40, B64, "awssk"), 'secretAccessKey:"{s}"')
    add("aws-mws-auth-token", "amzn" + ".mws." + uuid("mws"))
    add("azure-storage-account-key", fake(86, B64, "az") + "==",
        "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={s};EndpointSuffix=core.windows.net")
    add("azure-sas-token", fake(43, B62, "sas") + "%3D",
        "https://acct.blob.core.windows.net/c/b?sv=2022-11-02&ss=b&srt=sco&sp=rl&sig={s}")
    add("digitalocean-token", "dop" + "_v1_" + fake(64, HEX, "do"))
    add("heroku-api-key", uuid("heroku"), "HEROKU_API_KEY={s}")
    add("heroku-api-key-prefixed", "HRKU" + "-AA" + fake(58, B64URL, "hrku"))
    add("github-personal-access-token", gh("p_", "ghp"), "token: '{s}'")
    add("github-oauth-token", gh("o_", "gho"))
    add("github-app-token", gh("s_", "ghs"))
    add("github-refresh-token", gh("r_", "ghr"))
    add("github-fine-grained-pat",
        "github" + "_pat_" + fake(22, B62, "fg1") + "_" + fake(59, B62, "fg2"))
    add("gitlab-personal-access-token", "gl" + "pat-" + fake(20, B62, "gl"))
    add("npm-access-token", "np" + "m_" + fake(36, B62, "npm"))
    add("pypi-upload-token", "pypi-" + "AgEIcHlwaS5vcmc" + fake(70, B64URL, "pypi"))
    add("slack-token",
        "xo" + "xb-" + fake(12, DIGITS, "sl1") + "-" + fake(12, DIGITS, "sl2") + "-" + fake(24, B62, "sl3"))
    add("slack-app-token",
        "xa" + "pp-1-A" + fake(10, UPPER, "sa1") + "-" + fake(13, DIGITS, "sa2") + "-" + fake(64, HEX, "sa3"))
    add("slack-webhook-url",
        "services/T" + fake(9, UPPER, "sw1") + "/B" + fake(9, UPPER, "sw2") + "/" + fake(24, B62, "sw3"),
        "https://hooks.slack" + ".com/{s}")
    add("telegram-bot-token", fake(9, DIGITS, "tg1") + ":AA" + fake(33, B64URL, "tg2"))
    add("discord-webhook-url", fake(68, B64URL, "dw"),
        "https://discord.com/api/webhooks/" + fake(18, DIGITS, "dwid") + "/{s}")
    add("discord-bot-token",
        b64url(fake(18, DIGITS, "dbid").encode()) + "." + fake(6, B62, "db1") + "." + fake(38, B64URL, "db2"))
    add("stripe-live-secret-key", "sk" + "_live_" + fake(24, B62, "stl"))
    add("stripe-live-restricted-key", "rk" + "_live_" + fake(24, B62, "str"))
    add("stripe-webhook-secret", "wh" + "sec_" + fake(32, B62, "stw"))
    add("stripe-test-secret-key", "sk" + "_test_" + fake(24, B62, "stt"))
    add("stripe-publishable-key", "pk" + "_live_" + fake(24, B62, "stp"))
    add("square-access-token", "EA" + "AA" + fake(60, B64URL, "sq"))
    add("square-oauth-secret", "sq0" + "csp-" + fake(43, B64URL, "sqo"))
    add("shopify-access-token", "shp" + "at_" + fake(32, HEX, "shp"))
    add("google-api-key", "AI" + "za" + fake(35, B64URL, "goog"), 'apiKey:"{s}"')
    add("google-oauth-client-secret", "GOC" + "SPX-" + fake(28, B64URL, "gocs"))
    add("google-oauth-access-token", "ya" + "29." + fake(60, B64URL, "ya"))
    add("firebase-database-url", "acme-prod-7f3a", 'databaseURL:"https://{s}.firebaseio.com"')
    add("twilio-auth-token", fake(32, HEX, "twa"), 'twilioAuthToken:"{s}"')
    add("twilio-api-key-sid", "S" + "K" + fake(32, HEX, "twk"))
    add("twilio-account-sid", "A" + "C" + fake(32, HEX, "twc"))
    add("sendgrid-api-key", "S" + "G." + fake(22, B64URL, "sg1") + "." + fake(43, B64URL, "sg2"))
    add("mailgun-api-key", "ke" + "y-" + fake(32, HEX, "mg"))
    add("mailchimp-api-key", fake(32, HEX, "mc") + "-us14")
    add("anthropic-api-key", "sk-" + "ant-api03-" + fake(95, B64URL, "ant"))
    add("openai-api-key", "sk-" + "proj-" + fake(48, B64URL, "oai"))
    add("huggingface-token", "h" + "f_" + fake(34, string.ascii_letters, "hf"))
    add("postman-api-key", "PM" + "AK-" + fake(24, HEX, "pm1") + "-" + fake(34, HEX, "pm2"))
    add("databricks-token", "da" + "pi" + fake(32, HEX, "dbx"))
    add("newrelic-user-api-key", "NR" + "AK-" + fake(27, UPPER, "nr"))
    add("linear-api-key", "lin" + "_api_" + fake(40, B62, "lin"))
    text, body = pem()
    cases["pem-private-key"] = (text, body)
    add("jwt", make_jwt(), 'var session="{s}";')
    add("sentry-dsn", fake(32, HEX, "sentry"), 'dsn:"https://{s}@o123456.ingest.sentry.io/4501234"')
    add("postgres-connection-string", "Pg" + fake(14, B62, "pg"), "postgres://app_user:{s}@db.internal:5432/app")
    add("mysql-connection-string", "My" + fake(14, B62, "my"), "mysql://app_user:{s}@db.internal:3306/app")
    add("mongodb-connection-string", "Mo" + fake(14, B62, "mo"),
        "mongodb+srv://app_user:{s}@cluster0.abcde.mongodb.net/app")
    add("redis-connection-string", "Re" + fake(14, B62, "re"), "redis://:{s}@cache.internal:6379/0")
    add("amqp-connection-string", "Am" + fake(14, B62, "am"), "amqps://worker:{s}@mq.internal:5671/vhost")
    add("basic-auth-url", "Ba" + fake(14, B62, "ba"), "https://deploy:{s}@git.internal.corp/repo.git")
    add("authorization-header", fake(40, B64URL, "authz"), "Authorization: Bearer {s}")
    add("generic-api-key", fake(32, B62, "gen1"), 'apiKey:"{s}"')
    add("server-side-key", fake(32, B62, "svc"), "const SERVICE_KEY = '{s}';")
    add("generic-password", "Xy7!" + fake(8, B62, "pw"), 'dbPassword: "{s}"')
    add("generic-unquoted-assignment", fake(40, B62, "unq"), "\nSERVICE_API_KEY={s}\n")
    return cases


CASES = _positive_cases()


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            yield from _strings(key)
            yield from _strings(value)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            yield from _strings(item)


def assert_no_leak(signals, secret):
    fragments = [secret] + [line for line in re.split(r"\s+|\\n", secret) if len(line) >= 20]
    for signal in signals:
        for value in _strings(signal.to_dict()):
            for fragment in fragments:
                assert fragment not in value, f"secret leaked into {value!r}"
        assert secret not in repr(signal)


def kinds(signals):
    return [s.kind for s in signals]


def only(signals, rule_id):
    found = [s for s in signals if s.kind == f"secrets.{rule_id}"]
    assert len(found) == 1, kinds(signals)
    return found[0]


# --------------------------------------------------------------------------- rule table

def test_rule_table_covers_at_least_35_formats_with_unique_ids():
    ids = [rule.id for rule in RULES]
    assert len(ids) >= 35
    assert len(ids) == len(set(ids))
    assert isinstance(RULES, tuple)


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_is_well_formed(rule):
    assert isinstance(rule, SecretRule)
    assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", rule.id)
    assert isinstance(rule.pattern, re.Pattern)
    assert rule.severity in SEVERITIES
    assert 0.0 <= rule.confidence <= 1.0
    assert rule.reference.startswith("https://")
    assert rule.validator is None or callable(rule.validator)
    assert all(word == word.lower() and word for word in rule.keywords)
    assert "vulnerab" not in rule.title.lower()
    assert rule.title.strip() == rule.title and rule.title


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_pattern_has_no_unbounded_quantifier(rule):
    source = re.sub(r"\\.", "", rule.pattern.pattern)
    source = re.sub(r"\[[^\]]*\]", "C", source)
    assert "*" not in source and "+" not in source
    assert not re.search(r"\{[0-9]+,\}", source)


def test_rule_to_dict_is_json_serialisable():
    data = [rule.to_dict() for rule in RULES]
    encoded = json.loads(json.dumps(data))
    assert encoded[0]["id"] == RULES[0].id
    assert set(encoded[0]) >= {"id", "title", "pattern", "severity", "reference", "has_validator"}


def test_module_exports():
    for name in mod.__all__:
        assert hasattr(mod, name)
    assert {"scan_secrets", "RULES", "SecretRule"} <= set(mod.__all__)


def test_every_rule_has_a_positive_case():
    assert set(CASES) == {rule.id for rule in RULES}


def test_module_and_test_sources_contain_no_credential_shaped_literal():
    for path in (Path(mod.__file__), Path(__file__)):
        source = path.read_text(encoding="utf-8")
        assert source.isascii()
        assert scan_secrets(source) == [], path.name


def test_fixture_values_are_stable():
    assert fake(8, HEX, "x") == fake(8, HEX, "x")
    assert fake(8, HEX, "x") != fake(8, HEX, "y")


# --------------------------------------------------------------------------- detection

@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_format_is_detected_once_and_redacted(rule_id):
    text, secret = CASES[rule_id]
    signals = scan_secrets("var cfg = {" + text + "};")
    signal = only(signals, rule_id)
    assert kinds(signals) == [f"secrets.{rule_id}"], "another rule also fired"
    assert signal.analyzer == "secrets"
    assert signal.detail["rule"] == rule_id
    assert signal.detail["fingerprint"] == hashlib.sha256(secret.encode()).hexdigest()[:FINGERPRINT_CHARS]
    assert signal.detail["length"] == len(secret)
    assert "redacted" in signal.evidence or "***" in signal.evidence
    assert signal.references and signal.references[0].startswith("https://")
    assert_no_leak(signals, secret)


def test_all_formats_in_one_document_are_found_without_leaks():
    document = "\n".join(f"/* {i} */ {text}" for i, (text, _) in enumerate(CASES.values()))
    signals = scan_secrets(document)
    assert {s.detail["rule"] for s in signals} == set(CASES)
    for _, secret in CASES.values():
        assert_no_leak(signals, secret)


def test_signals_are_signal_instances_sorted_by_priority():
    document = "\n".join(text for text, _ in CASES.values())
    signals = scan_secrets(document)
    assert all(isinstance(s, Signal) for s in signals)
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)
    assert signals[0].severity == "high" and signals[-1].severity == "info"


def test_severity_tiers_for_stripe_keys():
    document = " ".join(CASES[r][0] for r in (
        "stripe-live-secret-key", "stripe-live-restricted-key",
        "stripe-test-secret-key", "stripe-publishable-key"))
    by_rule = {s.detail["rule"]: s.severity for s in scan_secrets(document)}
    assert by_rule == {
        "stripe-live-secret-key": "high",
        "stripe-live-restricted-key": "high",
        "stripe-test-secret-key": "low",
        "stripe-publishable-key": "info",
    }


def test_public_by_design_values_are_info():
    for rule_id in ("sentry-dsn", "firebase-database-url", "twilio-account-sid"):
        assert only(scan_secrets(CASES[rule_id][0]), rule_id).severity == "info"


@pytest.mark.parametrize("prefix_tail,rule_id", [
    ("p_", "github-personal-access-token"),
    ("o_", "github-oauth-token"),
    ("u_", "github-app-token"),
    ("s_", "github-app-token"),
    ("r_", "github-refresh-token"),
])
def test_github_prefix_families(prefix_tail, rule_id):
    token = gh(prefix_tail, "family" + prefix_tail)
    assert kinds(scan_secrets(f"x={token};")) == [f"secrets.{rule_id}"]


def test_github_token_too_short_is_ignored():
    assert scan_secrets("gh" + "p_" + fake(20, B62, "short")) == []


def test_openai_legacy_shape_is_detected():
    token = "sk-" + fake(20, B62, "o1") + "T3Blbk" + "FJ" + fake(20, B62, "o2")
    signals = scan_secrets(f'key = "{token}"')
    assert kinds(signals) == ["secrets.openai-api-key"]
    assert_no_leak(signals, token)


def test_aws_secret_requires_assignment_context():
    secret = fake(40, B64, "ctx")
    assert scan_secrets(f'var blob = "{secret}";') == []
    assert kinds(scan_secrets(f"AWS_SECRET_ACCESS_KEY={secret}\n")) == ["secrets.aws-secret-access-key"]


def test_aws_secret_rejects_hex_digest():
    digest = fake(40, HEX, "sha1")
    assert scan_secrets(f'aws_secret_access_key = "{digest}"') == []


def test_slack_user_token_with_three_numeric_parts():
    token = "xo" + "xp-" + "-".join(fake(11, DIGITS, f"u{i}") for i in range(3)) + "-" + fake(32, HEX, "u")
    assert kinds(scan_secrets(token)) == ["secrets.slack-token"]


def test_redis_password_only_url_and_mongodb_plain_scheme():
    password = "Zq" + fake(12, B62, "r2")
    assert kinds(scan_secrets(f"rediss://:{password}@cache:6380")) == ["secrets.redis-connection-string"]
    assert kinds(scan_secrets(f"mongodb://svc:{password}@m1:27017,m2:27017/db")) == [
        "secrets.mongodb-connection-string"]


def test_connection_string_evidence_keeps_host_but_not_password():
    text, secret = CASES["postgres-connection-string"]
    signal = only(scan_secrets(text), "postgres-connection-string")
    assert "db.internal" in signal.evidence and "app_user" in signal.evidence
    assert secret not in signal.evidence


def test_pem_block_with_escaped_newlines_in_javascript():
    text, body = pem("PRIVATE KEY", tag="esc", newline="\\n")
    signals = scan_secrets(f'const key = "{text}";')
    signal = only(signals, "pem-private-key")
    assert signal.severity == "high"
    assert_no_leak(signals, body)


@pytest.mark.parametrize("label", ["EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"])
def test_pem_block_variants(label):
    text, body = pem(label, tag=label)
    signals = scan_secrets(text)
    only(signals, "pem-private-key")
    assert_no_leak(signals, body)


def test_pem_public_key_and_certificate_are_ignored():
    body = "\n".join(fake(64, B64, f"pub{i}") for i in range(4))
    assert scan_secrets(f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----") == []
    assert scan_secrets(f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----") == []


def test_truncated_pem_block_is_still_reported():
    text, body = pem(tag="trunc")
    cut = text[: text.index("-----END")]
    signals = scan_secrets(cut)
    only(signals, "pem-private-key")
    assert_no_leak(signals, body)


# --------------------------------------------------------------------------- validators

def test_jwt_with_non_json_header_is_rejected():
    bogus = "eyJ" + fake(30, B62, "j1") + ".eyJ" + fake(40, B62, "j2") + "." + fake(43, B64URL, "j3")
    assert scan_secrets(bogus) == []


def test_jwt_without_alg_is_rejected():
    assert scan_secrets(make_jwt(header={"typ": "JWT", "kid": "k1"})) == []


def test_jwt_tutorial_example_is_skipped():
    token = make_jwt(payload={"sub": "1234567890", "name": "John Doe", "iat": 1516239022})
    assert scan_secrets(token) == []


def test_jwt_with_deeply_nested_header_does_not_crash():
    header = b64url(b'{"alg":' + b"[" * 1400 + b"]" * 1400 + b"}")
    token = header + "." + b64url(b'{"sub":"u"}') + "." + fake(43, B64URL, "deep")
    assert isinstance(scan_secrets(token), list)


def test_discord_token_needs_numeric_id_segment():
    shaped = "M" + fake(23, B62, "d1") + "." + fake(6, B62, "d2") + "." + fake(30, B64URL, "d3")
    assert scan_secrets(shaped) == []


def test_minified_property_chain_is_not_a_discord_token():
    chain = "ModuleFederationRuntimeX.assign.someVeryLongPropertyNameForTesting"
    assert scan_secrets(chain) == []


def test_authorization_header_carrying_jwt_is_reported_once_as_jwt():
    token = make_jwt(tag="authjwt")
    signals = scan_secrets(f"Authorization: Bearer {token}")
    assert kinds(signals) == ["secrets.jwt"]
    assert_no_leak(signals, token)


def test_authorization_header_built_at_runtime_is_ignored():
    assert scan_secrets('headers:{Authorization:"Bearer "+t,Accept:"application/json"}') == []
    assert scan_secrets('headers:{Authorization:"Bearer ".concat(e.accessToken)}') == []


def test_shannon_entropy_values():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abab") == pytest.approx(1.0)
    assert shannon_entropy("abcdefgh") == pytest.approx(3.0)
    assert shannon_entropy(fake(64, B62, "ent")) > 4.5


# --------------------------------------------------------------------------- generic rules

def test_generic_key_low_entropy_value_is_ignored():
    assert scan_secrets('apiKey:"aaaaaaaabbbbbbbb1111"') == []
    assert scan_secrets('client_secret = "my-client-settings-value"') == []


def test_generic_key_requires_minimum_length():
    assert scan_secrets('apiKey:"' + fake(12, B62, "tiny") + '"') == []


@pytest.mark.parametrize("line", [
    'apiKey:e.apiKey,secret:t.secret',
    'this.apiKey=n.config.apiKey;',
    'secret:"secret",password:"password"',
    'api_key:process.env.API_KEY',
    'clientSecret:"${CLIENT_SECRET}"',
    'access_token:"{{access_token}}"',
    'apiKey:"https://docs.site.test/keys/9f8a7b6c5d4e3f2a1b0c"',
])
def test_generic_key_code_references_are_ignored(line):
    assert scan_secrets(line) == []


def test_generic_key_in_json_and_escaped_json():
    secret = fake(32, B62, "json")
    assert kinds(scan_secrets(json.dumps({"client_secret": secret}))) == ["secrets.generic-api-key"]
    escaped = json.dumps(json.dumps({"api_key": secret}))
    signals = scan_secrets(escaped)
    assert kinds(signals) == ["secrets.generic-api-key"]
    assert_no_leak(signals, secret)


def test_generic_key_evidence_shows_name_and_masked_value():
    text, secret = CASES["generic-api-key"]
    signal = only(scan_secrets(text), "generic-api-key")
    assert signal.evidence.startswith('apiKey:"' + secret[:4])
    assert secret not in signal.evidence


@pytest.mark.parametrize("value", [
    "password", "new-password", "current-password", "Password1", "hunter2",
    "min8characters", "PasswordIsRequired", "changeme123", "testpass99!",
])
def test_generic_password_ui_strings_and_weak_values_are_ignored(value):
    assert scan_secrets(f'password:"{value}"') == []


def test_generic_password_does_not_match_derived_property_names():
    value = "Xy7!" + fake(8, B62, "hint")
    assert scan_secrets(f'passwordHint:"{value}"') == []
    assert scan_secrets(f'type:"password",id:"{value}"') == []


def test_generic_password_with_two_character_classes_needs_digits_and_length():
    assert kinds(scan_secrets('pwd = "letmein' + '2024"')) == ["secrets.generic-password"]
    assert scan_secrets('pwd = "letmein' + '24"') == []


def test_generic_password_literal_is_reported_and_masked():
    text, secret = CASES["generic-password"]
    signals = scan_secrets(text)
    signal = only(signals, "generic-password")
    assert set(signal.evidence.rsplit('"', 2)[1]) == {"*"}
    assert_no_leak(signals, secret)


def test_unquoted_assignment_in_query_string():
    secret = fake(40, B62, "qs")
    signals = scan_secrets(f'fetch("https://api.site.test/v1/items?page=2&api_key={secret}")')
    assert kinds(signals) == ["secrets.generic-unquoted-assignment"]
    assert only(signals, "generic-unquoted-assignment").severity == "low"
    assert_no_leak(signals, secret)


@pytest.mark.parametrize("line", [
    "this.apiKey=someVeryLongIdentifierNameWithoutDigits;",
    "var secret=require('crypto').randomBytes(32);",
    "obj.accessToken=window.localStorage.getItem('k');",
    "password=document.getElementById('password_field_123456').value",
])
def test_unquoted_assignment_ignores_code(line):
    assert scan_secrets(line) == []


def test_specific_rule_suppresses_generic_rule_on_same_value():
    token = gh("p_", "overlap")
    signals = scan_secrets(f'api_key = "{token}"\nAPI_TOKEN={token}\n')
    assert kinds(signals) == ["secrets.github-personal-access-token"]
    assert signals[0].detail["occurrences"] == 2


# --------------------------------------------------------------------------- placeholders

@pytest.mark.parametrize("text", [
    "AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
    'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY' + 'EXAMPLE' + 'KEY"',
    "gh" + "p_" + "x" * 36,
    "gh" + "p_" + "A" * 36,
    "sk" + "_live_" + "0" * 24,
    "sk" + "_live_" + "your_" + fake(19, B62, "ph"),
    'api_key = "your_api_key_goes_here_12345"',
    'apiKey: "<YOUR_API_KEY_0123456789abcdef>"',
    'secret: "0000000000000000000000000000000a"',
    'client_secret: "abcdefghijklmnop1234567890"',
    'apiKey: "test_' + fake(24, B62, "tk") + '"',
    "https://user:pass@example.com/path",
    "https://admin:" + fake(12, B62, "ex") + "@example.org/",
    "postgres://user:password@localhost:5432/db",
    "postgres://user:pass%23pass@db.internal/app",
    "http://foo:bar@localhost",
    "https://user:p%40ss@host",
    "http://[user:pwd]@domain.tld",
    "http://{ENCODED_USER}:{ENCODED_PASSWORD}@request.com",
    "http://user:password@127.0.0.1",
    "https://foo.com:123,foo:bar@bar.com",
    "HTTP://JeremyCline:Hunter2@EXAMPLE.COM",
    "PWD: '/Users/someone/projects/app1'",
    "postgres://${DB_USER}:${DB_PASS}@${DB_HOST}/app",
    "mongodb://<username>:<password>@host:27017",
    "https://your-project.firebaseio.com",
    "xo" + "xb-" + "123456789012-123456789012-" + "abcdefghijklmnopqrstuvwx",
    "key-" + "deadbeef" * 4,
    "SG." + "x" * 22 + "." + "x" * 43,
])
def test_placeholders_and_documentation_examples_are_skipped(text):
    assert scan_secrets(text) == []


def test_published_stripe_documentation_key_is_skipped():
    documented = "sk" + "_test_" + "4eC39HqLyjWDar" + "jtT1zdp7dc"
    assert scan_secrets(f'Stripe("{documented}")') == []


def test_github_oauth_marker_password_is_not_reported_and_token_is_masked():
    token = gh("p_", "clone")
    signals = scan_secrets(f"git clone https://{token}:x-oauth-basic@github.com/org/repo.git")
    assert kinds(signals) == ["secrets.github-personal-access-token"]
    assert_no_leak(signals, token)


# --------------------------------------------------------------------------- redaction

def test_other_reported_secret_in_context_is_masked():
    token = gh("p_", "ctx")
    password = "Pw" + fake(14, B62, "ctxpw")
    signals = scan_secrets(f"postgres://{token}:{password}@db.internal/app")
    assert sorted(kinds(signals)) == [
        "secrets.github-personal-access-token", "secrets.postgres-connection-string"]
    assert_no_leak(signals, token)
    assert_no_leak(signals, password)


def test_long_token_like_user_name_in_context_is_masked():
    user = fake(48, B62, "longuser")
    password = "Pw" + fake(14, B62, "longpw")
    signals = scan_secrets(f"https://{user}:{password}@git.internal.corp/x.git")
    only(signals, "basic-auth-url")
    assert_no_leak(signals, user)
    assert_no_leak(signals, password)


def test_password_equal_to_user_name_is_fully_masked():
    signals = scan_secrets("mysql" + "://svc9k2:" + "svc9k2" + "@db.internal/app")
    signal = only(signals, "mysql-connection-string")
    assert "svc9k2" not in signal.evidence
    assert_no_leak(signals, "svc9k2")


def test_short_secret_is_masked_completely():
    signals = scan_secrets("redis" + "://:" + "Ab3" + "@cache.internal:6379")
    signal = only(signals, "redis-connection-string")
    assert "***" in signal.evidence and "Ab3" not in signal.evidence


def test_source_label_is_reported_and_redacted():
    text, secret = CASES["github-personal-access-token"]
    source = f"https://app.site.test/main.js?debug_token={secret}"
    signals = scan_secrets(text, source=source)
    assert signals[0].detail["source"].startswith("https://app.site.test/main.js")
    assert_no_leak(signals, secret)


def test_source_is_omitted_when_empty_and_tolerates_non_strings():
    text, _ = CASES["npm-access-token"]
    assert "source" not in scan_secrets(text)[0].detail
    assert scan_secrets(text, source=12345)[0].detail["source"] == "12345"


def test_evidence_is_bounded_and_single_line():
    document = "\n".join(text for text, _ in CASES.values())
    for signal in scan_secrets(document):
        assert len(signal.evidence) <= MAX_EVIDENCE_CHARS
        assert "\n" not in signal.evidence


def test_fingerprint_correlates_same_secret_across_documents():
    token = CASES["npm-access-token"][1]
    first = scan_secrets(f"a={token}")[0].detail["fingerprint"]
    second = scan_secrets(f"\n\n  const b = '{token}'")[0].detail["fingerprint"]
    other = scan_secrets("np" + "m_" + fake(36, B62, "npm-other"))[0].detail["fingerprint"]
    assert first == second != other
    assert re.fullmatch(r"[0-9a-f]{%d}" % FINGERPRINT_CHARS, first)


# --------------------------------------------------------------------------- location, dedup, caps

def test_location_is_one_based_line_and_column():
    token = CASES["npm-access-token"][1]
    signal = scan_secrets(f"line one\nline two\n  var t = '{token}';\n")[0]
    assert signal.location == "3:12"
    assert (signal.detail["line"], signal.detail["column"]) == (3, 12)


def test_location_on_first_line_and_with_crlf():
    token = CASES["npm-access-token"][1]
    assert scan_secrets(token)[0].location == "1:1"
    assert scan_secrets(f"a\r\nb\r\nxy {token}")[0].location == "3:4"


def test_locations_are_correct_for_many_hits_on_many_lines():
    tokens = ["np" + "m_" + fake(36, B62, f"loc{i}") for i in range(5)]
    document = "".join("\n" * i + " " * i + f"t{i}='{t}';" for i, t in enumerate(tokens))
    lines = document.split("\n")
    by_print = {s.detail["fingerprint"]: s for s in scan_secrets(document)}
    for token in tokens:
        signal = by_print[hashlib.sha256(token.encode()).hexdigest()[:FINGERPRINT_CHARS]]
        line, column = (int(part) for part in signal.location.split(":"))
        assert lines[line - 1][column - 1:column - 1 + len(token)] == token


def test_identical_matches_are_deduplicated_with_occurrence_count():
    token = CASES["sendgrid-api-key"][1]
    signals = scan_secrets("\n".join(f"k{i}='{token}'" for i in range(7)))
    assert len(signals) == 1
    assert signals[0].detail["occurrences"] == 7
    assert signals[0].location == "1:5"


def test_distinct_values_of_one_rule_are_reported_separately():
    tokens = ["np" + "m_" + fake(36, B62, f"d{i}") for i in range(3)]
    signals = scan_secrets(" ".join(tokens))
    assert len(signals) == 3
    assert len({s.detail["fingerprint"] for s in signals}) == 3


def test_matches_per_rule_are_capped():
    tokens = ["np" + "m_" + fake(36, B62, f"cap{i}") for i in range(MAX_MATCHES_PER_RULE + 15)]
    signals = scan_secrets("\n".join(tokens))
    assert len(signals) == MAX_MATCHES_PER_RULE
    for token in tokens:
        assert_no_leak(signals, token)


def test_candidates_per_rule_are_capped():
    noise = ("np" + "m_" + "x" * 36 + " ") * (MAX_CANDIDATES_PER_RULE + 5)
    token = "np" + "m_" + fake(36, B62, "after-noise")
    assert scan_secrets(noise + token) == []
    assert len(scan_secrets(("np" + "m_" + "x" * 36 + " ") * 50 + token)) == 1


def test_output_is_deterministic():
    document = "\n".join(text for text, _ in CASES.values())
    first = [s.to_dict() for s in scan_secrets(document)]
    second = [s.to_dict() for s in scan_secrets(document)]
    assert first == second
    json.dumps(first)


# --------------------------------------------------------------------------- hostile and malformed input

@pytest.mark.parametrize("value", ["", None, 0, 12.5, b"", [], {}, object()])
def test_empty_and_non_text_input_yields_no_signals(value):
    assert scan_secrets(value) == []


def test_bytes_input_is_decoded_leniently():
    token = CASES["npm-access-token"][1]
    signals = scan_secrets(b"\xff\xfe\x00 token=" + token.encode() + b" \x80\x81")
    assert kinds(signals) == ["secrets.npm-access-token"]
    assert_no_leak(signals, token)


def test_control_characters_and_unicode_do_not_break_scanning():
    token = CASES["linear-api-key"][1]
    # NUL, SOH, right-to-left override, line separator, Cyrillic letters, an astral code point.
    odd = "".join(chr(point) for point in (0, 1, 0x202E, 0x2028, 0x43A, 0x43B, 0x44E, 0x447, 0x1F600))
    signals = scan_secrets(odd + " = '" + token + "' " + odd)
    assert kinds(signals) == ["secrets.linear-api-key"]
    assert "\x00" not in signals[0].evidence
    assert_no_leak(signals, token)


def test_token_embedded_in_longer_identifier_is_ignored():
    token = CASES["npm-access-token"][1]
    assert scan_secrets("prefix_" + token) == []
    assert scan_secrets(token + "EXTRA") == []
    assert scan_secrets("x" + CASES["github-personal-access-token"][1]) == []


def test_input_beyond_the_scan_limit_is_not_examined():
    token = CASES["npm-access-token"][1]
    assert scan_secrets(" " * MAX_INPUT_CHARS + token) == []
    inside = " " * (MAX_INPUT_CHARS - len(token)) + token
    assert kinds(scan_secrets(inside)) == ["secrets.npm-access-token"]


def test_benign_minified_javascript_yields_no_signals():
    js = (
        '!function(e,t){"use strict";var n={type:"password",autoComplete:"new-password",'
        'name:"api_key",placeholder:"Enter your API key"};function r(e){return e.token||e.apiKey}'
        'var i={integrity:"sha512-' + fake(86, B64, "sri") + '==",chunk:"' + fake(20, HEX, "chunk") + '",'
        'id:"' + uuid("benign") + '",csrf:"' + fake(32, HEX, "csrf") + '"};'
        'var o="data:image/png;base64,' + fake(600, B64, "img") + '";'
        'e.exports={secret:t.secret,password:n,key:"key-"+i.chunk,url:"https://cdn.site.test/a.js",'
        'auth:"Bearer "+r(t),re:/^https?:\\/\\/[^:]+:[^@]+@/,email:"mailto:someone@site.test"};'
        'var s={accessKeyId:e.AKIA,stage:"sk_live_",hint:"ghp_",jwt:"eyJ",mail:"us-east-1"}}(window,{});'
    )
    assert scan_secrets(js) == []


@pytest.mark.parametrize("unit", [
    "eyJ" + "A" * 60 + ".",
    "eyJ" + "A" * 40 + ".eyJ" + "B" * 40 + " ",
    "-----BEGIN PRIVATE KEY-----A" + " " * 80,
    "https://" + "a" * 70 + ":",
    "postgres://u:" + "p" * 130,
    "xoxb-" + "1-" * 12,
    "api_key=" + '"' + "a" * 250,
    "password : '" + "b" * 140,
    "authorization: bearer " + "." * 30,
    "0123456789abcdef" * 4 + "-us",
    "M" * 30 + "." + "N" * 6 + ".",
    "sv=2022-01-01&" + "a=b&" * 60,
    " secret" * 10 + "=",
    "\n",
    "\x00",
], ids=lambda unit: "unit-%s" % hashlib.sha256(unit.encode()).hexdigest()[:6])
def test_hostile_repetition_is_fast_and_clean(unit):
    text = unit * (1_000_000 // len(unit) + 1)
    started = time.perf_counter()
    signals = scan_secrets(text)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"{elapsed:.2f}s"
    assert isinstance(signals, list)


def _minified_js(size):
    parts = []
    total = 0
    index = 0
    while total < size:
        digest = hashlib.sha256(str(index).encode()).hexdigest()
        part = (
            f'function a{index}(e,t){{var n=e.password,r=t.apiKey||"";if(void 0===n)return null;'
            f'return{{token:r,secret:e.secret,key:"k{index}",url:"https://cdn.site.test/a/{index}.js",'
            f'id:"{digest}",hash:"{digest[:20]}"}}}}!function(){{window.__cfg{index}={{api_key:t,'
            f'password:n,authorization:"Bearer "+r,a:"sk_live_",b:"ghp_",c:"AKIA",d:"eyJ",e:"xoxb-",'
            f'f:"-----BEGIN",g:"postgres://",h:"us-east-1",i:"SG.",j:"glpat-"}}}}();'
        )
        parts.append(part)
        total += len(part)
        index += 1
    return "".join(parts)


def test_one_megabyte_of_minified_javascript_is_scanned_quickly():
    token = "gh" + "p_" + fake(36, B62, "perf")
    text = _minified_js(1_000_000) + f'var z="{token}";'
    assert len(text) >= 1_000_000 and "\n" not in text
    started = time.perf_counter()
    signals = scan_secrets(text, source="https://app.site.test/bundle.min.js")
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"{elapsed:.2f}s"
    assert kinds(signals) == ["secrets.github-personal-access-token"]
    assert signals[0].location == f"1:{text.index(token) + 1}"
    assert_no_leak(signals, token)
