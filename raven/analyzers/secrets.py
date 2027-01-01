"""Credential and secret pattern scanner for captured JavaScript and response bodies.

Purpose
    ``scan_secrets`` looks for well-known credential formats (cloud keys, SCM and
    SaaS tokens, JWTs, PEM private keys, credentials embedded in URLs and
    connection strings) plus a small set of generic ``api_key=`` / ``secret=`` /
    ``password=`` assignments that are gated by length and Shannon entropy.

Design choices
    * **Low false-positive rate first.** Every rule has a distinctive, bounded
      shape. Placeholders and documentation examples (``EXAMPLE``, ``xxxx``,
      ``your_api_key``, long runs of one character, template variables) are
      skipped. Generic rules require a quoted value or a strict unquoted shape and
      never fire on a value a more specific rule already reported.
    * **No secret leaves the module.** ``evidence`` always carries the value
      masked by ``redact``; ``detail["fingerprint"]`` is a short SHA-256 prefix so
      the same secret can be correlated across responses without storing it.
    * **Hostile input.** The text is bounded with ``bound`` before any pattern
      runs, all quantifiers are bounded, and each rule examines a capped number of
      candidates and reports a capped number of distinct values.

Limits
    * A match is a review priority, not proof that a credential is valid or
      active. Nothing here contacts a provider to verify a key.
    * Formats are matched by shape only; provider checksums are not verified.
    * Secrets that are split, encoded or built at runtime are not found.
    * Only the first ``MAX_INPUT_CHARS`` characters are scanned. When a rule hits
      its cap, later distinct values for that rule are not reported and
      ``detail["occurrences"]`` only counts what was examined.
    * Reference links were chosen from vendor documentation and are not checked
      at runtime.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import unquote

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "FINGERPRINT_CHARS",
    "MAX_CANDIDATES_PER_RULE",
    "MAX_MATCHES_PER_RULE",
    "MAX_SIGNALS",
    "RULES",
    "SecretRule",
    "scan_secrets",
    "shannon_entropy",
]

ANALYZER = "secrets"

# Distinct values reported per rule, and matches examined per rule (accepted,
# duplicate or rejected) before the rule stops scanning.
MAX_MATCHES_PER_RULE = 20
MAX_CANDIDATES_PER_RULE = 2000
MAX_SIGNALS = 500
FINGERPRINT_CHARS = 12

_EVIDENCE_CONTEXT = 60


@dataclass(frozen=True)
class SecretRule:
    """One credential format.

    ``pattern`` may define a named group ``secret``; when it does, only that
    group is treated as the credential and the rest of the match is context.
    ``validator`` receives the secret text and returns ``False`` to drop the
    match. ``keywords`` are lowercase literals; the pattern only runs when at
    least one of them occurs in the lowercased text (empty means always run).
    ``generic`` rules additionally reject dictionary-like values.
    """

    id: str
    title: str
    pattern: re.Pattern
    severity: str
    reference: str
    validator: Optional[Callable[[str], bool]] = None
    confidence: float = 0.8
    keywords: tuple = ()
    generic: bool = False

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "pattern": self.pattern.pattern,
            "severity": self.severity,
            "confidence": self.confidence,
            "reference": self.reference,
            "has_validator": self.validator is not None,
            "keywords": list(self.keywords),
            "generic": self.generic,
        }


# --------------------------------------------------------------------------- helpers

def shannon_entropy(value: str) -> float:
    """Shannon entropy of ``value`` in bits per character (0.0 for empty text)."""
    text = str(value)
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())


def _fingerprint(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()
    return digest[:FINGERPRINT_CHARS]


def _b64url_decode(segment: str) -> Optional[bytes]:
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except ValueError:  # binascii.Error is a ValueError
        return None


def _json_object(segment: str) -> Optional[dict]:
    raw = _b64url_decode(segment)
    if raw is None:
        return None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


# Words that mark a value as a placeholder whatever the rule. All are long or
# symbol-bearing enough that a random token contains them with negligible odds.
_PLACEHOLDER_WORDS = (
    "example", "sample", "placeholder", "changeme", "change_me", "change-me",
    "replace", "insert", "dummy", "redacted", "your_", "your-", "yourapi",
    "yourkey", "yoursecret", "yourtoken", "yourpass", "xxxx", "****", "....",
    "1234567", "abcdefg", "qwerty", "deadbeef", "foobar", "lorem", "undefined",
    "process.env", "project-id", "project_id", "projectid",
    "<", ">", "${", "#{", "{{", "}}", "%s", "$(",
)
# Extra words for generic assignment rules, where the value has no vendor shape.
_WEAK_WORDS = (
    "test", "demo", "fake", "secret", "passw", "token", "apikey", "api_key",
    "api-key", "default", "0000", "1234", "abcd", "asdf", "true", "false",
)
_TRIVIAL_PASSWORDS = frozenset({
    "pass", "password", "passwd", "pwd", "pw", "secret", "user", "username",
    "changeme", "none", "null", "token", "key", "x-oauth-basic", "x-access-token",
})
_RUN_RE = re.compile(r"(.)\1{5,}", re.S)
_CONTEXT_RUN_RE = re.compile(r"[A-Za-z0-9_+=-]{24,}", re.ASCII)

# SHA-256 prefixes of widely published documentation example values.
_DOC_EXAMPLE_FINGERPRINTS = frozenset({"2cafc0970149", "b1471f544cee"})


def _is_placeholder(secret: str) -> bool:
    if not any(c.isalnum() for c in secret):
        return True
    head = secret[:256]
    if len(secret) >= 12 and len(set(head)) < 6:
        return True
    if len(secret) <= 256:
        low = secret.lower()
        if any(word in low for word in _PLACEHOLDER_WORDS):
            return True
    # Long structured secrets (PEM, JWT) legitimately contain runs such as "AAAAAA".
    if len(secret) <= 128 and _RUN_RE.search(secret):
        return True
    return False


def _is_documentation_context(match_text: str) -> bool:
    return "example" in match_text[:300].lower()


def _is_weak(secret: str) -> bool:
    low = secret.lower()
    return any(word in low for word in _WEAK_WORDS)


def _char_classes(value: str) -> int:
    return (
        any(c.islower() for c in value)
        + any(c.isupper() for c in value)
        + any(c.isdigit() for c in value)
        + any(not c.isalnum() for c in value)
    )


def _min_entropy(bits: float) -> Callable[[str], bool]:
    def check(secret: str) -> bool:
        return shannon_entropy(secret) >= bits
    return check


_token = _min_entropy(3.3)       # base62/base64 token bodies
_hex_token = _min_entropy(3.0)   # hexadecimal token bodies
_dense = _min_entropy(4.2)       # rejects hex digests where base64 is expected


def _valid_jwt(secret: str) -> bool:
    parts = secret.split(".")
    if len(parts) != 3:
        return False
    header = _json_object(parts[0])
    if header is None or not isinstance(header.get("alg"), str):
        return False
    payload = _json_object(parts[1])
    if payload is None:
        return False
    # The token printed in most JWT tutorials.
    if payload.get("sub") == "1234567890" and payload.get("name") == "John Doe":
        return False
    return True


def _valid_discord_token(secret: str) -> bool:
    # The first segment of a bot token is the base64 of the numeric bot id.
    raw = _b64url_decode(secret.split(".", 1)[0])
    if raw is None or not 17 <= len(raw) <= 20:
        return False
    return raw.isdigit()


def _valid_pem_body(secret: str) -> bool:
    return sum(c.isalnum() for c in secret) >= 60


def _valid_mixed_letters(secret: str) -> bool:
    return shannon_entropy(secret) >= 4.0 and _char_classes(secret) >= 2


def _valid_url_password(secret: str) -> bool:
    # Tutorial URLs (``user:pass@host``, ``{USER}:{PASSWORD}@``) are the main noise here.
    low = unquote(secret).lower()
    if low in _TRIVIAL_PASSWORDS or low.startswith(("pass", "pwd")):
        return False
    return not any(mark in low for mark in ("secret", "passw", "{", "}", "[", "]"))


def _valid_basic_auth_password(secret: str) -> bool:
    decoded = unquote(secret)
    return _valid_url_password(secret) and len(decoded) >= 6 and _char_classes(decoded) >= 2


def _valid_bearer(secret: str) -> bool:
    return shannon_entropy(secret) >= 3.0 and _char_classes(secret) >= 2


def _valid_generic_key(secret: str) -> bool:
    if not any(c.isdigit() for c in secret) or not any(c.isalpha() for c in secret):
        return False
    if secret.startswith(("http://", "https://", "/", "./", "#", "data:")):
        return False
    needed = 3.2 if len(secret) < 24 else 3.5
    return shannon_entropy(secret) >= needed


def _valid_generic_password(secret: str) -> bool:
    if secret.lower() in _TRIVIAL_PASSWORDS:
        return False
    if secret.startswith(("/", "./", "../", "~/", "http://", "https://")):
        return False
    classes = _char_classes(secret)
    if classes >= 3:
        return True
    # Two character classes only: ask for more before calling it a password, so
    # interface strings such as "min8characters" stay quiet.
    digits = sum(c.isdigit() for c in secret)
    return classes == 2 and digits >= 2 and len(secret) >= 10 and shannon_entropy(secret) >= 3.0


def _valid_unquoted(secret: str) -> bool:
    digits = sum(c.isdigit() for c in secret)
    if digits < 3 or not any(c.isalpha() for c in secret):
        return False
    return shannon_entropy(secret) >= 3.7


# --------------------------------------------------------------------------- rules

_A = re.ASCII
_AI = re.ASCII | re.IGNORECASE

# ``key`` <optional quote> <separator> between a name and its value.
_SEP = r"""\\?["']?\s{0,3}(?:=>|[:=])\s{0,3}"""
_OPT_QUOTE = r"""(?:\\?["'`])?"""
_NOT_WORD_BEFORE = r"(?<![A-Za-z0-9_-])"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_CWE_798 = "https://cwe.mitre.org/data/definitions/798.html"
_GITHUB_REF = (
    "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/"
    "about-authentication-to-github"
)
_STRIPE_REF = "https://docs.stripe.com/keys"
_SLACK_REF = "https://api.slack.com/authentication/token-types"


def _connection_string(schemes: str) -> re.Pattern:
    return re.compile(
        r"(?<![A-Za-z0-9+.-])(?:" + schemes + r")://"
        r"""[^\s:@/'"`<>]{0,64}:(?P<secret>[^\s@/'"`<>]{1,128})@[^\s@/'"`<>:,]{1,253}""",
        _AI,
    )


RULES: tuple[SecretRule, ...] = (
    # ---- cloud providers
    SecretRule(
        id="aws-access-key-id",
        title="AWS access key id observed",
        pattern=re.compile(r"(?<![A-Za-z0-9+/=_-])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9+/=_-])", _A),
        severity="medium",
        reference="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
        keywords=("akia", "asia"),
    ),
    SecretRule(
        id="aws-secret-access-key",
        title="AWS secret access key assignment observed",
        pattern=re.compile(
            r"(?:aws[_.-]?secret(?:[_.-]?access)?(?:[_.-]?key)?|secret[_.-]?access[_.-]?key)"
            + _SEP + _OPT_QUOTE + r"(?P<secret>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
            _AI,
        ),
        severity="high",
        reference="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
        validator=_dense,
        confidence=0.75,
        keywords=("secret",),
    ),
    SecretRule(
        id="aws-mws-auth-token",
        title="Amazon MWS auth token observed",
        pattern=re.compile(r"amzn\.mws\." + _UUID + r"(?![0-9A-Za-z])", _A),
        severity="high",
        reference="https://developer-docs.amazon.com/sp-api/docs/authorizing-selling-partner-api-applications",
        validator=_hex_token,
        keywords=("amzn.mws.",),
    ),
    SecretRule(
        id="azure-storage-account-key",
        title="Azure storage account key observed in a connection string",
        pattern=re.compile(r"AccountKey=(?P<secret>[A-Za-z0-9+/]{86}==)", _A),
        severity="high",
        reference="https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage",
        validator=_dense,
        confidence=0.9,
        keywords=("accountkey=",),
    ),
    SecretRule(
        id="azure-sas-token",
        title="Azure shared access signature observed",
        pattern=re.compile(
            r"(?<![A-Za-z0-9])sv=20[0-9]{2}-[0-9]{2}-[0-9]{2}&[A-Za-z0-9%&=:;.+/_-]{0,300}?"
            r"(?<![A-Za-z0-9])sig=(?P<secret>[A-Za-z0-9%+/]{40,120}={0,2})",
            _A,
        ),
        severity="medium",
        reference="https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview",
        validator=_token,
        confidence=0.7,
        keywords=("sig=",),
    ),
    SecretRule(
        id="digitalocean-token",
        title="DigitalOcean access token observed",
        pattern=re.compile(_NOT_WORD_BEFORE + r"do[opr]_v1_[a-f0-9]{64}(?![0-9A-Za-z])", _A),
        severity="high",
        reference="https://docs.digitalocean.com/reference/api/create-personal-access-token/",
        validator=_hex_token,
        confidence=0.9,
        keywords=("dop_v1_", "doo_v1_", "dor_v1_"),
    ),
    SecretRule(
        id="heroku-api-key",
        title="Heroku API key assignment observed",
        pattern=re.compile(
            r"heroku[A-Za-z0-9_.-]{0,16}?(?:key|token|secret)" + _SEP + _OPT_QUOTE
            + r"(?P<secret>" + _UUID + r")(?![0-9A-Za-z-])",
            _AI,
        ),
        severity="high",
        reference="https://devcenter.heroku.com/articles/authentication",
        validator=_hex_token,
        confidence=0.7,
        keywords=("heroku",),
    ),
    SecretRule(
        id="heroku-api-key-prefixed",
        title="Heroku prefixed API key observed",
        pattern=re.compile(_NOT_WORD_BEFORE + r"HRKU-AA[A-Za-z0-9_-]{58}(?![A-Za-z0-9_-])", _A),
        severity="high",
        reference="https://devcenter.heroku.com/articles/authentication",
        validator=_token,
        confidence=0.85,
        keywords=("hrku-",),
    ),
    # ---- source control and package registries
    SecretRule(
        id="github-personal-access-token",
        title="GitHub personal access token observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])ghp_[A-Za-z0-9]{36,251}", _A),
        severity="high",
        reference=_GITHUB_REF,
        validator=_token,
        confidence=0.9,
        keywords=("ghp_",),
    ),
    SecretRule(
        id="github-oauth-token",
        title="GitHub OAuth access token observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])gho_[A-Za-z0-9]{36,251}", _A),
        severity="high",
        reference=_GITHUB_REF,
        validator=_token,
        confidence=0.9,
        keywords=("gho_",),
    ),
    SecretRule(
        id="github-app-token",
        title="GitHub App user-to-server or server-to-server token observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])gh[us]_[A-Za-z0-9]{36,251}", _A),
        severity="high",
        reference=_GITHUB_REF,
        validator=_token,
        confidence=0.9,
        keywords=("ghu_", "ghs_"),
    ),
    SecretRule(
        id="github-refresh-token",
        title="GitHub refresh token observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])ghr_[A-Za-z0-9]{36,251}", _A),
        severity="high",
        reference=_GITHUB_REF,
        validator=_token,
        confidence=0.9,
        keywords=("ghr_",),
    ),
    SecretRule(
        id="github-fine-grained-pat",
        title="GitHub fine-grained personal access token observed",
        pattern=re.compile(
            r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}(?![A-Za-z0-9])", _A
        ),
        severity="high",
        reference=_GITHUB_REF,
        validator=_token,
        confidence=0.95,
        keywords=("github_pat_",),
    ),
    SecretRule(
        id="gitlab-personal-access-token",
        title="GitLab personal access token observed",
        pattern=re.compile(_NOT_WORD_BEFORE + r"glpat-[A-Za-z0-9_-]{20,300}", _A),
        severity="high",
        reference="https://docs.gitlab.com/ee/security/token_overview.html",
        validator=_token,
        confidence=0.9,
        keywords=("glpat-",),
    ),
    SecretRule(
        id="npm-access-token",
        title="npm access token observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])", _A),
        severity="high",
        reference="https://docs.npmjs.com/about-access-tokens",
        validator=_token,
        confidence=0.9,
        keywords=("npm_",),
    ),
    SecretRule(
        id="pypi-upload-token",
        title="PyPI upload token observed",
        pattern=re.compile(_NOT_WORD_BEFORE + r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000}", _A),
        severity="high",
        reference="https://pypi.org/help/#apitoken",
        validator=_token,
        confidence=0.95,
        keywords=("pypi-ageichlwas5vcmc",),
    ),
    # ---- messaging and collaboration
    SecretRule(
        id="slack-token",
        title="Slack API token observed",
        pattern=re.compile(
            _NOT_WORD_BEFORE + r"xox[abprs]-(?:[0-9]{1,14}-){1,4}[A-Za-z0-9]{20,64}(?![A-Za-z0-9])", _A
        ),
        severity="high",
        reference=_SLACK_REF,
        validator=_token,
        confidence=0.9,
        keywords=("xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"),
    ),
    SecretRule(
        id="slack-app-token",
        title="Slack app-level token observed",
        pattern=re.compile(
            _NOT_WORD_BEFORE + r"xapp-[0-9]-[A-Z0-9]{8,14}-[0-9]{8,16}-[a-f0-9]{64}(?![0-9A-Za-z])", _A
        ),
        severity="high",
        reference=_SLACK_REF,
        validator=_hex_token,
        confidence=0.9,
        keywords=("xapp-",),
    ),
    SecretRule(
        id="slack-webhook-url",
        title="Slack incoming webhook URL observed",
        pattern=re.compile(
            r"https://hooks\.slack\.com/"
            r"(?P<secret>services/T[A-Z0-9]{6,14}/B[A-Z0-9]{6,14}/[A-Za-z0-9]{20,32})(?![A-Za-z0-9])",
            _A,
        ),
        severity="medium",
        reference="https://api.slack.com/messaging/webhooks",
        validator=_token,
        confidence=0.9,
        keywords=("hooks.slack.com/services/",),
    ),
    SecretRule(
        id="telegram-bot-token",
        title="Telegram bot token observed",
        pattern=re.compile(
            r"(?<![A-Za-z0-9_:.-])[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])", _A
        ),
        severity="high",
        reference="https://core.telegram.org/bots/api#authorizing-your-bot",
        validator=_token,
        confidence=0.85,
        keywords=(":aa",),
    ),
    SecretRule(
        id="discord-webhook-url",
        title="Discord webhook URL observed",
        pattern=re.compile(
            r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v[0-9]{1,2})?/webhooks/"
            r"[0-9]{17,20}/(?P<secret>[A-Za-z0-9_-]{60,80})(?![A-Za-z0-9_-])",
            _A,
        ),
        severity="medium",
        reference="https://discord.com/developers/docs/resources/webhook",
        validator=_token,
        confidence=0.9,
        keywords=("/webhooks/",),
    ),
    SecretRule(
        id="discord-bot-token",
        title="Discord bot token observed",
        pattern=re.compile(
            r"(?<![A-Za-z0-9_.-])[MNO][A-Za-z0-9_-]{22,26}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}"
            r"(?![A-Za-z0-9_-])",
            _A,
        ),
        severity="high",
        reference="https://discord.com/developers/docs/reference#authentication",
        validator=_valid_discord_token,
        confidence=0.85,
    ),
    # ---- payments and commerce
    SecretRule(
        id="stripe-live-secret-key",
        title="Stripe live secret key observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{24,247}", _A),
        severity="high",
        reference=_STRIPE_REF,
        validator=_token,
        confidence=0.95,
        keywords=("sk_live_",),
    ),
    SecretRule(
        id="stripe-live-restricted-key",
        title="Stripe live restricted key observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])rk_live_[A-Za-z0-9]{24,247}", _A),
        severity="high",
        reference=_STRIPE_REF,
        validator=_token,
        confidence=0.95,
        keywords=("rk_live_",),
    ),
    SecretRule(
        id="stripe-webhook-secret",
        title="Stripe webhook signing secret observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{32,64}(?![A-Za-z0-9])", _A),
        severity="medium",
        reference="https://docs.stripe.com/webhooks",
        validator=_token,
        confidence=0.9,
        keywords=("whsec_",),
    ),
    SecretRule(
        id="stripe-test-secret-key",
        title="Stripe test-mode secret or restricted key observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])[sr]k_test_[A-Za-z0-9]{24,247}", _A),
        severity="low",
        reference=_STRIPE_REF,
        validator=_token,
        confidence=0.9,
        keywords=("sk_test_", "rk_test_"),
    ),
    SecretRule(
        id="stripe-publishable-key",
        title="Stripe publishable key observed (public by design)",
        pattern=re.compile(r"(?<![A-Za-z0-9_])pk_(?:live|test)_[A-Za-z0-9]{24,247}", _A),
        severity="info",
        reference=_STRIPE_REF,
        validator=_token,
        confidence=0.9,
        keywords=("pk_live_", "pk_test_"),
    ),
    SecretRule(
        id="square-access-token",
        title="Square access token observed",
        pattern=re.compile(
            _NOT_WORD_BEFORE + r"(?:EAAA[A-Za-z0-9_-]{60}|sq0atp-[A-Za-z0-9_-]{22})(?![A-Za-z0-9_-])", _A
        ),
        severity="high",
        reference="https://developer.squareup.com/docs/build-basics/access-tokens",
        validator=_token,
        confidence=0.8,
        keywords=("eaaa", "sq0atp-"),
    ),
    SecretRule(
        id="square-oauth-secret",
        title="Square OAuth application secret observed",
        pattern=re.compile(_NOT_WORD_BEFORE + r"sq0csp-[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])", _A),
        severity="high",
        reference="https://developer.squareup.com/docs/oauth-api/overview",
        validator=_token,
        confidence=0.9,
        keywords=("sq0csp-",),
    ),
    SecretRule(
        id="shopify-access-token",
        title="Shopify access token or shared secret observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}(?![0-9A-Za-z])", _A),
        severity="high",
        reference="https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens",
        validator=_hex_token,
        confidence=0.9,
        keywords=("shpat_", "shpca_", "shppa_", "shpss_"),
    ),
    # ---- Google
    SecretRule(
        id="google-api-key",
        title="Google API key observed (check its restrictions)",
        pattern=re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])", _A),
        severity="low",
        reference="https://cloud.google.com/docs/authentication/api-keys",
        validator=_token,
        confidence=0.9,
        keywords=("aiza",),
    ),
    SecretRule(
        id="google-oauth-client-secret",
        title="Google OAuth client secret observed",
        pattern=re.compile(_NOT_WORD_BEFORE + r"GOCSPX-[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])", _A),
        severity="high",
        reference="https://developers.google.com/identity/protocols/oauth2",
        validator=_token,
        confidence=0.9,
        keywords=("gocspx-",),
    ),
    SecretRule(
        id="google-oauth-access-token",
        title="Google OAuth access token observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_.-])ya29\.[A-Za-z0-9_-]{30,1024}", _A),
        severity="medium",
        reference="https://developers.google.com/identity/protocols/oauth2",
        validator=_token,
        confidence=0.85,
        keywords=("ya29.",),
    ),
    SecretRule(
        id="firebase-database-url",
        title="Firebase Realtime Database URL observed (check its security rules)",
        pattern=re.compile(
            r"https://(?P<secret>[a-z0-9-]{4,63})\."
            r"(?:firebaseio\.com|[a-z0-9-]{4,30}\.firebasedatabase\.app)(?![A-Za-z0-9.-])",
            _A,
        ),
        severity="info",
        reference="https://firebase.google.com/docs/database/security",
        confidence=0.9,
        keywords=("firebaseio.com", "firebasedatabase.app"),
    ),
    # ---- email and telephony
    SecretRule(
        id="twilio-auth-token",
        title="Twilio auth token assignment observed",
        pattern=re.compile(
            r"twilio[A-Za-z0-9_.-]{0,24}?token" + _SEP + _OPT_QUOTE
            + r"(?P<secret>[0-9a-f]{32})(?![0-9A-Za-z])",
            _AI,
        ),
        severity="high",
        reference="https://www.twilio.com/docs/iam/api/authtoken",
        validator=_hex_token,
        confidence=0.75,
        keywords=("twilio",),
    ),
    SecretRule(
        id="twilio-api-key-sid",
        title="Twilio API key SID observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_-])SK[0-9a-f]{32}(?![0-9A-Za-z_-])", _A),
        severity="medium",
        reference="https://www.twilio.com/docs/iam/api-keys",
        validator=_hex_token,
        confidence=0.7,
    ),
    SecretRule(
        id="twilio-account-sid",
        title="Twilio account SID observed (identifier, not a secret)",
        pattern=re.compile(r"(?<![A-Za-z0-9_-])AC[0-9a-f]{32}(?![0-9A-Za-z_-])", _A),
        severity="info",
        reference="https://www.twilio.com/docs/iam/api/account",
        validator=_hex_token,
        confidence=0.7,
    ),
    SecretRule(
        id="sendgrid-api-key",
        title="SendGrid API key observed",
        pattern=re.compile(
            _NOT_WORD_BEFORE + r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])", _A
        ),
        severity="high",
        reference="https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys",
        validator=_token,
        confidence=0.95,
        keywords=("sg.",),
    ),
    SecretRule(
        id="mailgun-api-key",
        title="Mailgun private API key observed",
        pattern=re.compile(r"(?<![A-Za-z0-9])key-[0-9a-f]{32}(?![0-9A-Za-z])", _A),
        severity="medium",
        reference="https://documentation.mailgun.com/docs/mailgun/api-reference/authentication/",
        validator=_hex_token,
        confidence=0.6,
        keywords=("key-",),
    ),
    SecretRule(
        id="mailchimp-api-key",
        title="Mailchimp API key observed",
        pattern=re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{32}-us[0-9]{1,2}(?![0-9A-Za-z])", _A),
        severity="high",
        reference="https://mailchimp.com/developer/marketing/guides/quick-start/",
        validator=_hex_token,
        confidence=0.85,
        keywords=("-us",),
    ),
    # ---- AI and developer platforms
    SecretRule(
        id="anthropic-api-key",
        title="Anthropic API key observed",
        pattern=re.compile(
            _NOT_WORD_BEFORE + r"sk-ant-(?:api|admin|sid|oat)[0-9]{2}-[A-Za-z0-9_-]{80,128}", _A
        ),
        severity="high",
        reference="https://docs.anthropic.com/en/api/getting-started",
        validator=_token,
        confidence=0.95,
        keywords=("sk-ant-",),
    ),
    SecretRule(
        id="openai-api-key",
        title="OpenAI API key observed",
        pattern=re.compile(
            _NOT_WORD_BEFORE + r"sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,220}"
            r"|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}(?![A-Za-z0-9]))",
            _A,
        ),
        severity="high",
        reference="https://platform.openai.com/docs/api-reference/authentication",
        validator=_token,
        confidence=0.9,
        keywords=("sk-proj-", "sk-svcacct-", "sk-admin-", "t3blbkfj"),
    ),
    SecretRule(
        id="huggingface-token",
        title="Hugging Face access token observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z]{34}(?![A-Za-z0-9])", _A),
        severity="high",
        reference="https://huggingface.co/docs/hub/security-tokens",
        validator=_valid_mixed_letters,
        confidence=0.8,
        keywords=("hf_",),
    ),
    SecretRule(
        id="postman-api-key",
        title="Postman API key observed",
        pattern=re.compile(_NOT_WORD_BEFORE + r"PMAK-[0-9a-f]{24}-[0-9a-f]{34}(?![0-9A-Za-z])", _A),
        severity="high",
        reference="https://learning.postman.com/docs/developer/postman-api/authentication/",
        validator=_hex_token,
        confidence=0.95,
        keywords=("pmak-",),
    ),
    SecretRule(
        id="databricks-token",
        title="Databricks personal access token observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_-])dapi[0-9a-f]{32}(?:-[0-9])?(?![0-9A-Za-z])", _A),
        severity="high",
        reference="https://docs.databricks.com/en/dev-tools/auth/pat.html",
        validator=_hex_token,
        confidence=0.85,
        keywords=("dapi",),
    ),
    SecretRule(
        id="newrelic-user-api-key",
        title="New Relic user API key observed",
        pattern=re.compile(_NOT_WORD_BEFORE + r"NRAK-[A-Z0-9]{27}(?![A-Za-z0-9])", _A),
        severity="high",
        reference="https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/",
        validator=_token,
        confidence=0.9,
        keywords=("nrak-",),
    ),
    SecretRule(
        id="linear-api-key",
        title="Linear API key observed",
        pattern=re.compile(r"(?<![A-Za-z0-9_])lin_api_[A-Za-z0-9]{40}(?![A-Za-z0-9])", _A),
        severity="high",
        reference="https://linear.app/docs/api-and-webhooks",
        validator=_token,
        confidence=0.9,
        keywords=("lin_api_",),
    ),
    # ---- structured secrets
    SecretRule(
        id="pem-private-key",
        title="PEM private key block observed",
        pattern=re.compile(
            r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----"
            r"(?:\s|\\[rn]){0,8}"
            r"(?P<secret>[A-Za-z0-9+/=][A-Za-z0-9+/=\s\\]{62,16382}[A-Za-z0-9+/=])",
            _A,
        ),
        severity="high",
        reference="https://datatracker.ietf.org/doc/html/rfc7468",
        validator=_valid_pem_body,
        confidence=0.9,
        keywords=("private key",),
    ),
    SecretRule(
        id="jwt",
        title="JSON Web Token observed",
        pattern=re.compile(
            r"(?<![A-Za-z0-9_.-])eyJ[A-Za-z0-9_-]{8,2048}\.eyJ[A-Za-z0-9_-]{8,8192}\."
            r"[A-Za-z0-9_-]{16,1024}",
            _A,
        ),
        severity="medium",
        reference="https://datatracker.ietf.org/doc/html/rfc7519",
        validator=_valid_jwt,
        confidence=0.8,
        keywords=("eyj",),
    ),
    SecretRule(
        id="sentry-dsn",
        title="Sentry DSN observed (public by design)",
        pattern=re.compile(
            r"https?://(?P<secret>[0-9a-f]{32}(?::[0-9a-f]{32})?)@"
            r"(?=[A-Za-z0-9.-]{0,120}sentry)[A-Za-z0-9.-]{1,200}/[0-9]{1,12}(?![0-9A-Za-z])",
            _AI,
        ),
        severity="info",
        reference="https://docs.sentry.io/concepts/key-terms/dsn-explainer/",
        validator=_hex_token,
        confidence=0.9,
        keywords=("sentry",),
    ),
    # ---- credentials embedded in URLs
    SecretRule(
        id="postgres-connection-string",
        title="PostgreSQL connection string with a password observed",
        pattern=_connection_string(r"postgres(?:ql)?"),
        severity="high",
        reference="https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING",
        validator=_valid_url_password,
        keywords=("postgres://", "postgresql://"),
    ),
    SecretRule(
        id="mysql-connection-string",
        title="MySQL connection string with a password observed",
        pattern=_connection_string(r"mysql|mariadb"),
        severity="high",
        reference="https://dev.mysql.com/doc/refman/8.0/en/connecting-using-uri-or-key-value-pairs.html",
        validator=_valid_url_password,
        keywords=("mysql://", "mariadb://"),
    ),
    SecretRule(
        id="mongodb-connection-string",
        title="MongoDB connection string with a password observed",
        pattern=_connection_string(r"mongodb(?:\+srv)?"),
        severity="high",
        reference="https://www.mongodb.com/docs/manual/reference/connection-string/",
        validator=_valid_url_password,
        keywords=("mongodb://", "mongodb+srv://"),
    ),
    SecretRule(
        id="redis-connection-string",
        title="Redis connection string with a password observed",
        pattern=_connection_string(r"rediss?"),
        severity="high",
        reference="https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
        validator=_valid_url_password,
        keywords=("redis://", "rediss://"),
    ),
    SecretRule(
        id="amqp-connection-string",
        title="AMQP connection string with a password observed",
        pattern=_connection_string(r"amqps?"),
        severity="high",
        reference="https://www.rabbitmq.com/docs/uri-spec",
        validator=_valid_url_password,
        keywords=("amqp://", "amqps://"),
    ),
    SecretRule(
        id="basic-auth-url",
        title="URL with embedded credentials observed",
        pattern=re.compile(
            r"(?<![A-Za-z0-9+.-])(?:https?|ftps?|sftp|ssh|git|wss?|ldaps?|smtps?|imaps?)://"
            r"""[^\s:@/'"`<>]{1,64}:(?P<secret>[^\s@/,'"`<>]{6,128})@[A-Za-z0-9.-]{1,253}""",
            _AI,
        ),
        severity="medium",
        reference="https://datatracker.ietf.org/doc/html/rfc3986#section-3.2.1",
        validator=_valid_basic_auth_password,
        confidence=0.6,
        keywords=("://",),
    ),
    SecretRule(
        id="authorization-header",
        title="Authorization header value observed",
        pattern=re.compile(
            r"(?<![A-Za-z0-9_])authorization" + _SEP + _OPT_QUOTE
            + r"(?:bearer|basic|token)\s{1,3}(?P<secret>[A-Za-z0-9._~+/-]{16,2048}={0,2})",
            _AI,
        ),
        severity="medium",
        reference="https://datatracker.ietf.org/doc/html/rfc6750",
        validator=_valid_bearer,
        confidence=0.6,
        keywords=("authorization",),
    ),
    # ---- generic assignments, gated by length and entropy
    SecretRule(
        id="generic-api-key",
        title="High-entropy value assigned to a key or secret name",
        pattern=re.compile(
            r"(?:api[_-]?key|api[_-]?secret|api[_-]?token|secret[_-]?key|client[_-]?secret"
            r"|app[_-]?secret|consumer[_-]?secret|access[_-]?token|auth[_-]?token"
            r"|private[_-]?key|encryption[_-]?key|signing[_-]?key|secret)"
            + _SEP + r"""(?P<q>\\?["'`])(?P<secret>[^\s"'`\\]{16,200})(?P=q)""",
            _AI,
        ),
        severity="medium",
        reference=_CWE_798,
        validator=_valid_generic_key,
        confidence=0.5,
        keywords=("key", "secret", "token"),
        generic=True,
    ),
    SecretRule(
        # Named for the server's own use. Not "server": a browser subscribes to push messages with a public "server key".
        id="server-side-key",
        title="High-entropy value assigned to the name of a service, admin or internal key",
        pattern=re.compile(
            r"(?<![A-Za-z])(?:service|internal|admin|master|deploy|backend|webhook|cron|job)[_-]?(?:api[_-]?)?(?:key|token|secret)"
            + _SEP + r"""(?P<q>\\?["'`])(?P<secret>[^\s"'`\\]{16,200})(?P=q)""",
            _AI,
        ),
        severity="medium",
        reference=_CWE_798,
        validator=_valid_generic_key,
        confidence=0.6,
        keywords=("key", "secret", "token"),
        generic=True,
    ),
    SecretRule(
        id="generic-password",
        title="Literal value assigned to a password name",
        pattern=re.compile(
            r"(?:pass(?:word|wd|phrase)?|pwd)"
            + _SEP + r"""(?P<q>\\?["'`])(?P<secret>[^\s"'`\\]{8,128})(?P=q)""",
            _AI,
        ),
        severity="medium",
        reference=_CWE_798,
        validator=_valid_generic_password,
        confidence=0.4,
        keywords=("pass", "pwd"),
        generic=True,
    ),
    SecretRule(
        id="generic-unquoted-assignment",
        title="High-entropy unquoted value assigned to a key, secret or password name",
        pattern=re.compile(
            r"(?<![^\s;&?])[A-Za-z0-9_]{0,32}"
            r"(?:api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|secret|passw(?:or)?d|pwd)"
            r"[A-Za-z0-9_]{0,16}=(?P<secret>[A-Za-z0-9+/_-]{20,200}={0,2})(?![A-Za-z0-9+/_=.(\[-])",
            _AI,
        ),
        severity="low",
        reference=_CWE_798,
        validator=_valid_unquoted,
        confidence=0.35,
        keywords=("key", "secret", "token", "passw", "pwd"),
        generic=True,
    ),
)


# --------------------------------------------------------------------------- scanning

@dataclass
class _Hit:
    rule: SecretRule
    order: int
    start: int          # span of the secret itself
    end: int
    match_start: int    # span of the whole pattern match (secret plus context)
    match_end: int
    secret: str
    occurrences: int = 1


class _Claims:
    """Spans already reported, so a later (more generic) rule does not repeat them."""

    def __init__(self) -> None:
        self._spans: list = []
        self._starts: list = []
        self._max_end: list = []

    def add(self, spans: list) -> None:
        if not spans:
            return
        self._spans.extend(spans)
        self._spans.sort()
        self._starts = [s for s, _ in self._spans]
        self._max_end = []
        highest = -1
        for _, end in self._spans:
            highest = max(highest, end)
            self._max_end.append(highest)

    def overlaps(self, start: int, end: int) -> bool:
        index = bisect_left(self._starts, end)
        return index > 0 and self._max_end[index - 1] > start


def _run_rule(rule: SecretRule, order: int, body: str, claims: _Claims) -> tuple:
    found: dict = {}
    spans: list = []
    has_group = "secret" in rule.pattern.groupindex
    examined = 0
    for match in rule.pattern.finditer(body):
        examined += 1
        if examined > MAX_CANDIDATES_PER_RULE:
            break
        start, end = match.span("secret") if has_group else match.span()
        secret = body[start:end]
        known = found.get(secret)
        if known is not None:
            known.occurrences += 1
            spans.append(match.span())
            continue
        if len(found) >= MAX_MATCHES_PER_RULE:
            break
        if claims.overlaps(start, end):
            continue
        if _is_placeholder(secret) or _is_documentation_context(match.group(0)):
            continue
        if rule.generic and _is_weak(secret):
            continue
        if rule.validator is not None and not rule.validator(secret):
            continue
        if _fingerprint(secret) in _DOC_EXAMPLE_FINGERPRINTS:
            continue
        found[secret] = _Hit(rule, order, start, end, match.start(), match.end(), secret)
        spans.append(match.span())
    return list(found.values()), spans


def _mask_context(fragment: str, secrets: list) -> str:
    """Mask anything secret-like in the context around a match.

    The context of one rule can hold a value another rule reported (a token used
    as the user name of a URL), so every reported secret is masked first and any
    remaining long token-like run second.
    """
    if not fragment:
        return ""
    for other in secrets:
        if other in fragment:
            fragment = fragment.replace(other, redact(other))
    return _CONTEXT_RUN_RE.sub(lambda m: redact(m.group(0)), fragment)


def _evidence(body: str, hit: _Hit, secrets: list) -> str:
    masked = redact(hit.secret)
    lead = body[max(hit.match_start, hit.start - _EVIDENCE_CONTEXT):hit.start]
    tail = body[hit.end:min(hit.match_end, hit.end + _EVIDENCE_CONTEXT)]
    text = clip(_mask_context(lead, secrets) + masked + _mask_context(tail, secrets))
    # A short password can equal other parts of the match (``root:root@``).
    return masked if hit.secret in text else text


def scan_secrets(text, *, source: str = "") -> list:
    """Scan ``text`` for credential-shaped values and return redacted signals.

    ``text`` is captured JavaScript or a response body (``str`` or ``bytes``);
    only the first ``MAX_INPUT_CHARS`` characters are examined. ``source`` is an
    optional label (usually the URL the text came from) copied into
    ``detail["source"]``. ``location`` is ``"line:column"`` (1-based) of the
    secret's first occurrence. The secret itself is never returned: ``evidence``
    is masked with ``redact`` and ``detail["fingerprint"]`` holds the first
    ``FINGERPRINT_CHARS`` hex characters of its SHA-256.
    """
    body = bound(text)
    if not body:
        return []
    lowered = body.lower()
    claims = _Claims()
    hits: list = []
    for order, rule in enumerate(RULES):
        if rule.keywords and not any(word in lowered for word in rule.keywords):
            continue
        found, spans = _run_rule(rule, order, body, claims)
        hits.extend(found)
        claims.add(spans)

    hits.sort(key=lambda h: (h.start, h.order))
    # Longest first, so a secret that contains another one is masked as a whole.
    secrets = sorted({h.secret for h in hits}, key=lambda value: (-len(value), value))
    label = str(source)[:2000] if source else ""
    for value in secrets:
        if value in label:
            label = label.replace(value, redact(value))
    label = clip(label, 200)
    signals: list = []
    line, last_newline, cursor = 1, -1, 0
    for hit in hits:
        # Offsets are visited in ascending order, so each character is counted once.
        line += body.count("\n", cursor, hit.start)
        newline = body.rfind("\n", cursor, hit.start)
        if newline != -1:
            last_newline = newline
        cursor = hit.start
        column = hit.start - last_newline
        detail = {
            "rule": hit.rule.id,
            "fingerprint": _fingerprint(hit.secret),
            "length": len(hit.secret),
            "entropy": round(shannon_entropy(hit.secret), 2),
            "line": line,
            "column": column,
            "occurrences": hit.occurrences,
        }
        if label:
            detail["source"] = label
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.{hit.rule.id}",
            title=hit.rule.title,
            severity=hit.rule.severity,
            confidence=hit.rule.confidence,
            evidence=_evidence(body, hit, secrets),
            location=f"{line}:{column}",
            detail=detail,
            references=(hit.rule.reference,),
        ))
    return sort_signals(signals)[:MAX_SIGNALS]
