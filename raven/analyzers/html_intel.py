"""Passive page intelligence from one captured HTML document.

``extract_html`` reads a document RAVEN already holds and returns an
:class:`HtmlIntel`: identifying metadata, every resource reference typed by kind,
anchors, comments, hidden inputs and ``data-*`` attributes, inline JSON islands
and framework state blobs, masked contact details and framework fingerprints.
``analyze_html`` turns that record into review signals, ``link_inventory`` splits
the collected URLs by scope and ``summarize_html`` gives counts for a dashboard.
Forms belong to ``html_forms`` and JavaScript sinks to ``dom_sinks``; this module
covers the rest of the page and never fetches, renders or executes anything.

Limits worth knowing before trusting the output:

* **Tokeniser, not a browser.** The document is tokenised with
  ``html.parser.HTMLParser``; there is no tree construction and nothing added by
  script is visible. Its recovery rules differ between Python patch levels, so
  three constructs are normalised first: a ``<`` that cannot start markup and
  every ``<![ ... ]>`` section are read as text, a comment opener with no ``-->``
  after it is read as text (``notes`` says ``unterminated-comment``; markup
  after it is still read, the dangling comment itself is not recorded), and
  whatever follows the last ``>`` is text. The time the standard tokeniser
  itself needs for very dense tag soup is outside this module's control.
* **Bounded.** Input is cut to ``MAX_HTML_CHARS``, every collection has a cap and
  the scans of inline scripts, visible text and comments have work budgets.
  ``truncated`` and ``limits_hit`` say when that happened; a page padded with
  decoys can push later items out.
* **First party is a guess.** There is no public-suffix list offline. Hosts are
  compared by a registrable-domain heuristic (last two labels, a short list of
  two-level suffixes and of shared hosting suffixes), and every label built on
  it says so.
* **State blobs are located, not dumped.** JSON islands report size, top-level
  key names and the paths of keys that look sensitive. Values are never stored.
  Blobs written as JavaScript rather than JSON are sized by a bracket scan and
  their key names are found by pattern, which is approximate.
* **Redaction is heuristic.** Free text (title, meta content, comment excerpts,
  hidden and ``data-*`` values) is masked when it is stored. A policy delivered
  by ``<meta>`` (Content-Security-Policy, Permissions-Policy) is the exception:
  it is kept as written, because masking would destroy its hash sources. URLs
  keep their bounded raw form on the dataclasses, because scope checks need it,
  and are masked in ``to_dict()``, ``repr()``, signals and inventories; do not
  log the raw ``url``/``href`` attributes or ``dataclasses.asdict()`` of a
  record. E-mail addresses and telephone numbers are only ever kept masked.
* **Signals are review priorities.** Nothing here is a vulnerability verdict.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from html import unescape
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from raven.scope import Scope, canonical_url

from .base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "MAX_HTML_CHARS",
    "RESOURCE_KINDS",
    "Alternate",
    "Anchor",
    "Comment",
    "Contact",
    "DataAttribute",
    "DebugHint",
    "FieldHint",
    "FrameworkHint",
    "HiddenInput",
    "HtmlIntel",
    "JsonIsland",
    "MetaTag",
    "Resource",
    "analyze_html",
    "extract_html",
    "link_inventory",
    "summarize_html",
]

ANALYZER = "html_intel"

MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_ATTR_CHARS = 4096
MAX_ATTRS_PER_TAG = 100
MAX_URL_CHARS = 2048
MAX_TITLE_CHARS = 300
MAX_META = 200
MAX_META_CONTENT = 600
MAX_CSP_CHARS = 4000
MAX_RESOURCES = 2000
MAX_ANCHORS = 2000
MAX_ALTERNATES = 200
MAX_COMMENTS = 200
MAX_PLAIN_COMMENTS = 50
MAX_COMMENTS_SCANNED = 2000
MAX_COMMENT_CHARS = 2000
MAX_COMMENT_SCAN_CHARS = 400_000
MAX_COMMENT_EXCERPT = 240
MAX_HIDDEN_INPUTS = 300
MAX_DATA_ATTRIBUTES = 300
MAX_DATA_NAMES_SEEN = 3000
MAX_ISLANDS = 80
MAX_ISLANDS_PER_ATTR = 3
MAX_STATE_ASSIGNMENTS = 40
MAX_ASSIGN_CANDIDATES = 20000
MAX_ISLAND_PARSE_CHARS = 1_500_000
MAX_ISLAND_KEYS = 60
MAX_SENSITIVE_KEYS = 40
MAX_JSON_NODES = 20000
MAX_JSON_DEPTH = 12
MAX_CONTACTS = 200
MAX_FIELDS = 200
MAX_DEBUG_HINTS = 60
MAX_TEXT_SCAN_CHARS = 500_000
MAX_SCRIPT_SCAN_CHARS = 1_500_000
MAX_BRACKET_SCAN_CHARS = 1_200_000
MAX_PARSE_BUDGET_CHARS = 6_000_000
MAX_NAME_SCAN_CHARS = 1_000_000
MAX_INVENTORY_URLS = 2000
_MAX_SIGNALS_PER_KIND = 25
_MAX_EXAMPLES = 5

# Stands in for a "<" that cannot start markup while the tokeniser runs. The same
# private-use character arriving in the input is replaced first (see ``_prepare``).
_LT = "\ue000"
_STRAY_LT_RE = re.compile(r"<(?![A-Za-z/?]|![^\[])")
_NO_ATTRS: dict = {}

# --- text shapes ----------------------------------------------------------------------

_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]{0,30}):")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]{1,400}")
_URL_STRIP = "".join(chr(c) for c in range(0x21))
_URL_DROP = {9: None, 10: None, 13: None}

_TOKEN_CHARS_RE = re.compile(r"[A-Za-z0-9+/_\-=.~:|%]{16,2048}")
_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9+/_=\-]{20,4000}")
_WORDY_SEGMENT_RE = re.compile(r"[a-z0-9_\-]{0,4000}")
# A slug: lower-case words, plain numbers and "v2"-style markers joined by "-" or "_".
_SLUG_PART = r"(?:[a-z]{1,11}|[0-9]{1,6}|v[0-9]{1,3})"
_SLUG_RE = re.compile(_SLUG_PART + r"(?:[_\-]" + _SLUG_PART + r"){1,40}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{5,1000}\.[A-Za-z0-9_\-]{5,2000}\.[A-Za-z0-9_\-]{0,1000}")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_BEARER_RE = re.compile(r"(?i)(?<![a-z0-9])(bearer\s{1,3})([A-Za-z0-9._~+/=\-]{8,500})")
_USERINFO_RE = re.compile(r"(://[^/\s:@]{1,100}:)([^@\s/]{1,200})@")
_KV_SECRET_RE = re.compile(
    r"(?i)(?<![a-z0-9])"
    r"((?:[a-z0-9]{1,20}[_\-.]){0,3}"
    r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key"
    r"|secret[_\-]?key|client[_\-]?secret|auth(?:orization)?|credentials?|cookie"
    r"|session(?:[_\-]?id)?|key)"
    r"(?:[_\-][a-z0-9]{1,20}){0,2}"
    r"[\"']?\s{0,3}[:=]\s{0,3})"
    r"(?:\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|([^\s\"'<>&,;]{1,300}))"
)
_PASSWORD_IS_RE = re.compile(
    r"(?i)(?<![a-z0-9])((?:pass(?:word|wd)?|pwd)\s{1,3}(?:is|was)\s{1,3})([^\s<>]{1,100})"
)
# Prefixes are assembled from pieces so no credential-shaped literal exists in this file.
_KNOWN_KEY_RE = re.compile(
    "(?<![A-Za-z0-9])(?:" + "|".join((
        "A" "KIA[0-9A-Z]{16}",
        "AS" "IA[0-9A-Z]{16}",
        "gh" "[pousr]_[A-Za-z0-9]{30,255}",
        "github" "_pat_[A-Za-z0-9_]{30,255}",
        "xox" "[abprs]-[A-Za-z0-9\\-]{10,250}",
        "AI" "za[0-9A-Za-z_\\-]{35}",
        "[sr]k" "_(?:live|test)_[0-9A-Za-z]{16,200}",
        "SG" "\\.[A-Za-z0-9_\\-]{16,64}\\.[A-Za-z0-9_\\-]{16,64}",
        "gl" "pat-[A-Za-z0-9_\\-]{20,64}",
        "ya29" "\\.[A-Za-z0-9_\\-]{20,500}",
        "npm" "_[A-Za-z0-9]{36}",
    )) + ")"
)
_PEM_HEAD_RE = re.compile("-----BEGIN" + " [A-Z ]{0,30}PRIVATE" + " KEY-----")
_PEM_FOOT = "-----END"

_EMAIL_CORE = (
    r"[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@[A-Za-z0-9][A-Za-z0-9\-]{0,62}"
    r"(?:\.[A-Za-z0-9\-]{1,63}){1,6}"
)
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+\-])" + _EMAIL_CORE + r"(?![A-Za-z0-9\-])")
_EMAIL_FULL_RE = re.compile(_EMAIL_CORE)
_FILE_TLDS = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "bmp", "css", "js", "mjs",
    "json", "map", "html", "htm", "php", "woff", "woff2", "ttf", "eot", "mp4", "webm", "pdf",
})
# Groups are separated by a mandatory separator, so digits cannot be split in two ways.
_PHONE_RE = re.compile(
    r"(?<![\w+.\-/:=#@])"
    r"(\+\d{8,15}|\+?\(?\d{1,4}\)?(?:[ .\-]{1,2}\(?\d{1,5}\)?){1,6})"
    r"(?![\w\-/@])"
)
_IPV4_SHAPE_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_DATE_SHAPE_RE = re.compile(r"(?:19|20)\d{2}[ .\-]{1,2}\d{1,2}[ .\-]{1,2}\d{1,2}(?!\d)")
_IPV4_IN_TEXT_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")

# --- comment classification -----------------------------------------------------------

_C_URL_RE = re.compile(r"(?i)(?<![a-z0-9])(?:https?|wss?|ftp)://[^\s\"'<>]{3,300}")
_C_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_/.:<~])/(?:[A-Za-z0-9_.~%@+\-]{1,64}/){1,10}[A-Za-z0-9_.~%@+\-]{0,64}"
    r"|(?<![A-Za-z0-9_/.:<~])/(?:api|admin|internal|debug|graphql|rest|private|backup|actuator"
    r"|swagger|v[0-9]{1,2})(?![A-Za-z0-9_\-])"
    r"|(?<![A-Za-z0-9_])[A-Za-z0-9_\-]{1,64}\.(?:php|aspx?|jsp|bak|sql|env|zip|tar|gz|log|conf"
    r"|config|ini|ya?ml|old|swp|pem|key)(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:\\[A-Za-z0-9_ .\\\-]{2,200}"
)
_C_TAG_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9\-]{0,30}(?:\s[^<>]{0,400})?/?>")
_C_CODE_RE = re.compile(
    r"(?<![A-Za-z0-9_$])(?:function\s{0,3}[A-Za-z0-9_$]{0,40}\s{0,3}\(|(?:var|let|const)\s{1,3}"
    r"[A-Za-z_$][A-Za-z0-9_$]{0,40}\s{0,3}=|console\.[a-z]{2,10}\s{0,3}\(|document\.[A-Za-z]{2,30}"
    r"|window\.[A-Za-z_$]{2,30}|\$\(\s{0,3}[\"'#.a-z]|<\?(?:php|=)|<%[=@ ]|\{%\s|\{\{\s{0,3}[A-Za-z_]"
    r"|(?:SELECT|INSERT INTO|UPDATE|DELETE FROM)\s{1,3}[A-Za-z_*`\"])"
)
_C_NOTE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:todo|fixme|hack|debug(?:ging)?|workaround|temporar(?:y|ily)|deprecated"
    r"|remove\s{1,3}(?:this|me|before|after|when)|do\s{1,3}not\s{1,3}(?:ship|deploy|commit|remove)"
    r"|for\s{1,3}testing|test\s{1,3}only|not\s{1,3}for\s{1,3}production)(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])(?:XXX|WIP|BUG)(?![A-Za-z0-9_])"
)
_C_INTERNAL_HOST_RE = re.compile(
    r"(?i)(?<![a-z0-9.\-])[a-z0-9][a-z0-9\-]{0,62}(?:\.[a-z0-9\-]{1,63}){0,4}"
    r"\.(?:local|internal|intranet|corp|lan)(?![a-z0-9\-.])"
)
_PLACEHOLDER_VALUES = frozenset({
    "true", "false", "null", "none", "undefined", "required", "optional", "string", "changeme",
    "example", "placeholder", "redacted", "hidden", "masked", "missing", "invalid", "expired",
    "password", "secret", "token", "field", "value", "here",
})

# --- names ----------------------------------------------------------------------------

_SECRET_SUBSTRINGS = (
    "csrf", "xsrf", "token", "nonce", "secret", "passw", "apikey", "api_key", "api-key",
    "viewstate", "eventvalidation", "signature", "session", "credential", "authenticity",
    "bearer", "private",
)
_SECRET_WORDS = frozenset({
    "key", "auth", "sid", "sig", "pwd", "pass", "otp", "jwt", "hmac", "cvv", "cvc", "ssn",
    "cookie", "dsn", "salt", "hash",
})
_SENSITIVE_KEY_SUBSTRINGS = (
    "password", "passwd", "secret", "token", "apikey", "api_key", "privatekey", "private_key",
    "credential", "authorization", "sessionid", "session_id", "csrf", "xsrf", "bearer",
    "connectionstring", "connection_string", "accesskey", "access_key", "signature",
)
_SENSITIVE_KEY_WORDS = frozenset({"jwt", "pwd", "dsn", "salt", "otp", "cookie", "hmac", "auth"})
_BENIGN_KEY_WORDS = frozenset({
    "public", "publishable", "site", "type", "name", "header", "param", "field", "expires",
    "expiry", "expiration", "ttl", "url", "uri", "endpoint", "policy", "label", "placeholder",
    "length", "enabled", "required", "error", "message", "count", "strength", "rules", "pattern",
    "hint", "min", "max", "provider", "method", "mode", "status", "state", "at", "in",
})
_ID_WORDS = frozenset({"id", "ids", "uuid", "guid", "uid", "pk", "oid", "sku", "ref"})
_CONFIG_WORDS = frozenset({
    "config", "configuration", "settings", "options", "props", "state", "env", "environment",
    "endpoint", "api", "url", "uri", "host", "base", "feature", "features", "flag", "flags",
    "version", "build", "release", "revision", "commit", "sentry", "locale", "debug", "role",
    "roles", "permission", "permissions", "user", "username", "email", "account", "tenant",
    "org", "organization", "customer", "client", "app", "tracking", "analytics", "gtm",
    "region", "stage", "plan", "page", "store", "payload", "context", "admin", "scope",
})
_DULL_DATA_NAMES = frozenset({
    "data-testid", "data-test", "data-test-id", "data-cy", "data-qa", "data-toggle",
    "data-target", "data-dismiss", "data-placement", "data-reactid", "data-src", "data-srcset",
    "data-index", "data-slide", "data-slide-to", "data-ride", "data-parent", "data-title",
    "data-content", "data-label", "data-tooltip", "data-original-title", "data-lazy",
})
_STATE_ATTRS = frozenset({"wire:snapshot", "wire:initial-data", "wire:effects"})
_RAW_POLICY_KEYS = frozenset({
    "content-security-policy", "content-security-policy-report-only", "permissions-policy",
})
_FIELD_WORDS = {
    "payment": frozenset({"card", "cardnumber", "ccnum", "ccnumber", "cc", "pan", "cvv", "cvc",
                          "csc", "iban", "routing"}),
    "identity": frozenset({"ssn", "sin", "nin", "passport", "taxid", "tin", "nationalid"}),
    "otp": frozenset({"otp", "totp", "mfa", "pin", "2fa", "passcode"}),
    "secret": frozenset({"secret", "token", "apikey"}),
    "password": frozenset({"password", "passwd", "pwd"}),
}
_FIELD_AUTOCOMPLETE = {
    "current-password": "password", "new-password": "password", "one-time-code": "otp",
    "cc-number": "payment", "cc-csc": "payment", "cc-exp": "payment",
}

# --- hosts ----------------------------------------------------------------------------

# Two-level public suffixes that are common enough to matter; not a full list.
_MULTI_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "nhs.uk", "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "co.nz", "org.nz",
    "net.nz", "govt.nz", "ac.nz", "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "co.kr", "or.kr",
    "go.kr", "co.in", "net.in", "org.in", "gov.in", "ac.in", "co.il", "org.il", "net.il",
    "ac.il", "gov.il", "muni.il", "com.br", "net.br", "org.br", "gov.br", "com.cn", "net.cn",
    "org.cn", "gov.cn", "com.tw", "com.hk", "com.sg", "com.my", "com.ph", "com.vn", "co.th",
    "co.id", "com.mx", "com.ar", "com.co", "com.pe", "com.tr", "com.sa", "com.eg", "com.ng",
    "co.za", "org.za", "co.ke", "com.ua", "com.pl", "com.es", "com.pt", "com.gr", "co.at",
    "or.at",
})
# Shared hosting: the label left of these belongs to a tenant, not to the platform.
_TENANT_SUFFIXES = frozenset({
    "github.io", "gitlab.io", "herokuapp.com", "cloudfront.net", "azurewebsites.net",
    "azureedge.net", "trafficmanager.net", "web.app", "firebaseapp.com", "appspot.com",
    "netlify.app", "vercel.app", "now.sh", "pages.dev", "workers.dev", "blogspot.com",
    "fastly.net", "akamaized.net", "akamaihd.net", "edgekey.net", "b-cdn.net", "r2.dev",
    "fly.dev", "onrender.com", "surge.sh", "glitch.me", "repl.co", "myshopify.com",
    "ngrok.io", "ngrok-free.app", "ondigitalocean.app",
})
# Platforms whose tenant label is not next to the suffix: every host is its own site.
_FULL_HOST_SUFFIXES = (
    ".amazonaws.com", ".core.windows.net", ".cloudapp.azure.com", ".googleusercontent.com",
    ".digitaloceanspaces.com",
)
_INTERNAL_TLDS = frozenset({
    "local", "internal", "intranet", "corp", "lan", "home", "localdomain", "test", "invalid",
    "localhost",
})
_NONPROD_WORDS = frozenset({
    "staging", "stage", "stg", "dev", "devel", "develop", "development", "test", "testing",
    "tst", "qa", "uat", "preprod", "pprd", "preview", "sandbox", "sbx", "internal", "intranet",
    "corp", "local", "beta", "alpha", "canary", "demo", "nonprod", "integration", "debug", "lab",
})

# --- resources ------------------------------------------------------------------------

RESOURCE_KINDS = (
    "script", "stylesheet", "image", "iframe", "media", "object", "embed", "preload",
    "prefetch", "dns-prefetch", "preconnect", "manifest", "favicon", "link",
)
_ICON_RELS = frozenset({"icon", "apple-touch-icon", "apple-touch-icon-precomposed", "mask-icon",
                        "fluid-icon"})
_ACTIVE_KINDS = frozenset({"script", "stylesheet", "iframe", "object", "embed", "manifest"})
_PASSIVE_KINDS = frozenset({"image", "media", "favicon", "prefetch"})
_ACTIVE_PRELOAD_AS = frozenset({"script", "style", "worker", "document", "fetch", "font", ""})
_STRONG_SRI = frozenset({"sha256", "sha384", "sha512"})
_SRCSET_DESCRIPTOR_RE = re.compile(r"\d{1,6}(?:\.\d{1,6})?[wxh]")
_JS_TYPES = frozenset({
    "", "module", "text/javascript", "application/javascript", "text/ecmascript",
    "application/ecmascript", "application/x-javascript", "text/babel", "text/jsx",
})

# --- frameworks -----------------------------------------------------------------------

_FW_EXACT = {
    "ng-app": "AngularJS", "ng-controller": "AngularJS", "ng-version": "Angular",
    "ng-server-context": "Angular", "data-reactroot": "React", "data-reactid": "React",
    "data-server-rendered": "Vue", "v-cloak": "Vue", "x-data": "Alpine.js",
    "x-init": "Alpine.js", "x-cloak": "Alpine.js", "data-controller": "Stimulus",
    "astro-island": "Astro", "data-n-head": "Nuxt", "data-n-head-ssr": "Nuxt",
    "data-turbo": "Hotwire Turbo", "data-turbolinks": "Turbolinks", "amp": "AMP",
    "⚡": "AMP", "data-page": "Inertia.js", "data-blazor-enhance": "Blazor",
    "q:container": "Qwik", "up-follow": "Unpoly", "up-target": "Unpoly",
}
_FW_PREFIXES = (
    ("ng-reflect-", "Angular"), ("_ngcontent-", "Angular"), ("_nghost-", "Angular"),
    ("ng-", "AngularJS"), ("data-ng-", "AngularJS"), ("v-", "Vue"), ("data-v-", "Vue"),
    ("hx-", "htmx"), ("data-hx-", "htmx"), ("x-on:", "Alpine.js"), ("x-bind:", "Alpine.js"),
    ("data-turbo-", "Hotwire Turbo"), ("data-turbolinks-", "Turbolinks"),
    ("wire:", "Livewire"), ("phx-", "Phoenix LiveView"), ("data-phx-", "Phoenix LiveView"),
    ("data-astro-", "Astro"), ("data-sveltekit-", "SvelteKit"), ("data-svelte", "Svelte"),
    ("q:", "Qwik"), ("data-drupal-", "Drupal"), ("data-wp-", "WordPress"),
    ("data-elementor-", "Elementor"), ("data-bs-", "Bootstrap 5"), ("data-ember-", "Ember"),
    ("data-nuxt-", "Nuxt"), ("data-gatsby-", "Gatsby"), ("data-react-", "React"),
    ("data-shopify", "Shopify"), ("data-rh", "React Helmet"), ("data-emotion", "Emotion"),
    ("data-styled", "styled-components"), ("data-next-", "Next.js"),
)
_FW_BY_FIRST: dict = {}
for _prefix, _fw in _FW_PREFIXES:
    _FW_BY_FIRST.setdefault(_prefix[0], []).append((_prefix, _fw))
for _name in _FW_EXACT:
    _FW_BY_FIRST.setdefault(_name[0], [])
_FW_TAGS = {
    "astro-island": "Astro", "astro-slot": "Astro", "turbo-frame": "Hotwire Turbo",
    "turbo-stream": "Hotwire Turbo", "router-outlet": "Angular", "ion-app": "Ionic",
    "ion-content": "Ionic", "nuxt-loading-indicator": "Nuxt",
}
_FW_TAG_PREFIXES = (("amp-", "AMP"), ("ion-", "Ionic"), ("mat-", "Angular Material"),
                    ("sl-", "Shoelace"))
_FW_IDS = {
    "__next": "Next.js", "__nuxt": "Nuxt", "___gatsby": "Gatsby", "__gatsby": "Gatsby",
    "svelte": "Svelte", "__docusaurus": "Docusaurus", "__layout": "Nuxt",
    "djDebug": "Django Debug Toolbar",
}

# --- state blobs ----------------------------------------------------------------------

_ASSIGN_RE = re.compile(
    r"(?<![\w$.])(?:(?:window|self|globalThis)\s{0,3}"
    r"(?:\.\s{0,3}([A-Za-z_$][\w$]{1,60})|\[\s{0,3}[\"']([A-Za-z_$][\w$]{1,60})[\"']\s{0,3}\])"
    r"|(__[A-Za-z0-9_$]{2,60}))\s{0,5}=(?!=)\s{0,5}"
)
_STATE_NAME_RE = re.compile(
    r"(?i)state|config|settings|initial|preload|bootstrap|props|store|context|appdata|pagedata"
    r"|(?<![a-z])env(?![a-z])|__data|payload"
)
_ISLAND_FRAMEWORKS = {
    "__next_data__": "Next.js", "__nuxt__": "Nuxt", "__nuxt_data__": "Nuxt",
    "__preloaded_state__": "Redux", "__redux_state__": "Redux", "__apollo_state__": "Apollo",
    "__remixcontext": "Remix", "__staticrouterhydrationdata": "React Router",
    "__relay_store__": "Relay", "drupalsettings": "Drupal", "drupal-settings-json": "Drupal",
    "___gatsby": "Gatsby", "__gatsby": "Gatsby", "__sveltekit_data": "SvelteKit",
    "data-page": "Inertia.js", "wire:snapshot": "Livewire", "wire:initial-data": "Livewire",
    "wire:effects": "Livewire", "__frontity_state__": "Frontity", "__ember_meta__": "Ember",
}
_JS_TOKEN_RE = re.compile(
    r'"(?:[^"\\\n]|\\.){0,20000}"|\'(?:[^\'\\\n]|\\.){0,20000}\'|`(?:[^`\\]|\\.){0,20000}`'
    r"|[{}\[\]();\n]", re.S)
_JS_ESCAPE_RE = re.compile(r"\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", re.S)
_JS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0",
               "\n": ""}
_UNPARSED_KEY_RE = re.compile(r"[\"']?([A-Za-z_$][A-Za-z0-9_$\-]{1,60})[\"']?\s{0,3}:")
_DECODER = json.JSONDecoder()

# --- build hints ----------------------------------------------------------------------

_SOURCE_MAP_RE = re.compile(r"[#@]\s{0,2}sourceMappingURL=([^\s'\"*]{1,400})")
_ENV_DEV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])[\"']?(?:node_env|environment|app_env|env)[\"']?\s{0,3}[:=]\s{0,3}"
    r"[\"'](dev|development|local|staging|test)[\"']"
)
_DEBUG_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_$])[\"']?debug[\"']?\s{0,3}[:=]\s{0,3}(?:true|!0)(?![A-Za-z0-9_$])"
)
_DEV_MARKERS = (
    ("webpackHotUpdate", "dev-server", "webpack hot-update runtime"),
    ("__webpack_hmr", "dev-server", "webpack HMR endpoint"),
    ("/@vite/client", "dev-server", "Vite dev client"),
    ("__vite_plugin_react_preamble_installed__", "dev-server", "Vite React refresh preamble"),
    ("livereload.js", "dev-server", "LiveReload client"),
    ("browser-sync", "dev-server", "Browsersync client"),
)
_DEBUG_URL_MARKERS = (
    ("/@vite/client", "dev-server", "Vite dev client"),
    ("/@react-refresh", "dev-server", "React refresh runtime"),
    ("webpack-dev-server", "dev-server", "webpack-dev-server client"),
    ("/__webpack_hmr", "dev-server", "webpack HMR endpoint"),
    (".hot-update.", "dev-server", "webpack hot-update chunk"),
    ("livereload.js", "dev-server", "LiveReload client"),
    ("browser-sync", "dev-server", "Browsersync client"),
    ("/__debug__/", "debug-toolbar", "Django Debug Toolbar asset"),
    ("debug_toolbar", "debug-toolbar", "Django Debug Toolbar asset"),
    ("/_debugbar/", "debug-toolbar", "Laravel Debugbar asset"),
    ("/_profiler/", "debug-toolbar", "Symfony profiler"),
    ("/_wdt/", "debug-toolbar", "Symfony web debug toolbar"),
    (".development.js", "debug-build", "development build file name"),
    (".dev.js", "debug-build", "development build file name"),
    (".debug.js", "debug-build", "debug build file name"),
    ("-debug.js", "debug-build", "debug build file name"),
    (".src.js", "debug-build", "unminified source file name"),
    ("unminified", "debug-build", "unminified file name"),
)

_VERSION = r"(\d{1,4}(?:\.\d{1,6}){1,3}(?:-[0-9A-Za-z.]{1,20})?)"
_LIB_NAME = r"[A-Za-z0-9._\-]{1,60}"
_LIB_CDN_RES = (
    re.compile(r"/ajax/libs/(" + _LIB_NAME + r")/" + _VERSION + r"/"),
    re.compile(r"/(?:npm|gh/" + _LIB_NAME + r")/((?:@" + _LIB_NAME + r"/)?" + _LIB_NAME + r")@"
               + _VERSION + r"(?:/|$)"),
    re.compile(r"^/((?:@" + _LIB_NAME + r"/)?" + _LIB_NAME + r")@" + _VERSION + r"(?:/|$)"),
)
_LIB_DIR_RE = re.compile(r"/([A-Za-z][A-Za-z0-9_\-]{1,40})/" + _VERSION + r"/")
_LIB_FILE_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9_]{0,40}(?:[.\-][A-Za-z][A-Za-z0-9_]{0,20}){0,3})[\-.@]v?" + _VERSION
    + r"(?:[.\-](?:min|slim|bundle|umd|esm|prod|production|dev|development|debug|pack|full|core"
    r"|lite|all)){0,3}\.(?:m?js|css)"
)
_LIB_QUERY_RE = re.compile(r"(?:^|&)(?:ver|v|version)=" + _VERSION + r"(?:&|$)")
_LIB_STEM_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9_\-]{1,40}?)(?:[.\-](?:min|slim|bundle|umd|esm|prod|production|pack"
    r"|full|core|lite|all)){0,3}\.(?:m?js|css)"
)
_GENERIC_DIRS = frozenset({
    "ui", "js", "css", "lib", "libs", "dist", "v", "release", "releases", "build", "static",
    "assets", "npm", "ajax", "api", "vendor", "public", "cdn", "files", "themes", "plugins",
})

# --- references -----------------------------------------------------------------------

_REF_SRI = ("https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",)
_REF_MIXED = ("https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",)
_REF_BASE = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Element/base",)
_REF_OPENER = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/rel/noopener",)
_REF_SANDBOX = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe#sandbox",)
_REF_COMMENTS = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/01-Information_Gathering/"
    "05-Review_Web_Page_Content_for_Information_Leakage",
)
_REF_HINTS = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/rel/preconnect",)
_REF_TRANSPORT = (
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
)
_REF_AUTOCOMPLETE = (
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/autocomplete",
)


# --- small helpers --------------------------------------------------------------------

def _tokens(text: str) -> frozenset:
    """Lower-case word tokens of a name (camelCase and separators split)."""
    spaced = _CAMEL_RE.sub(r"\1 \2", text[:200])
    return frozenset(t for t in _NON_ALNUM_RE.split(spaced.lower()) if t)


def _secret_strength(name: str) -> int:
    """2 when a name clearly holds a credential, 1 when it only might, else 0."""
    low = name[:200].lower()
    if any(s in low for s in _SECRET_SUBSTRINGS):
        return 2
    return 1 if _tokens(name) & _SECRET_WORDS else 0


def _sensitive_key_name(name: str) -> bool:
    """True for a JSON key whose name suggests a credential, not a setting about one."""
    low = name[:200].lower()
    tokens = _tokens(name)
    if tokens & _BENIGN_KEY_WORDS:
        return False
    return any(s in low for s in _SENSITIVE_KEY_SUBSTRINGS) or bool(tokens & _SENSITIVE_KEY_WORDS)


def _mixed_alnum(text: str) -> bool:
    return any(c.isdigit() for c in text) and any(c.isalpha() for c in text)


def _token_like(text: str) -> bool:
    return len(text) >= 20 and _mixed_alnum(text) and len(set(text)) >= 8


def _looks_token(value: str) -> bool:
    """True when a single value has the shape of a credential rather than of prose."""
    text = value.strip()[:MAX_URL_CHARS]
    if len(text) < 16:
        return False
    if _JWT_RE.match(text) or _KNOWN_KEY_RE.match(text):
        return True
    if not _TOKEN_CHARS_RE.fullmatch(text):
        return False
    if not _mixed_alnum(text):
        return len(text) >= 32 and text.lower() != text and text.upper() != text and "." not in text
    return len(set(text)) >= 8


def _url_shaped(value: str) -> bool:
    """A single URL or path, as opposed to free text that merely starts like one."""
    if not (value.startswith("/") or value[:8].lower().startswith(("http://", "https://"))):
        return False
    return not any(c.isspace() for c in value)


def _mask_email(address: str) -> str:
    local, _, domain = address.partition("@")
    head = local[:1] if len(local) > 2 else ""
    return f"{head}***@{clip(domain.lower(), 80)}"


def _mask_phone(digits: str, plus: bool) -> str:
    return ("+" if plus else "") + "*" * max(len(digits) - 2, 0) + digits[-2:]


def _redact_run(match: re.Match) -> str:
    run = match.group(0)
    if "/" in run:
        segments = run.split("/")
        # A path keeps its words; only token-shaped segments are masked.
        if all(len(s) < 12 or _WORDY_SEGMENT_RE.fullmatch(s) for s in segments):
            return "/".join(redact(s) if _token_like(s) else s for s in segments)
    return redact(run) if _token_like(run) else run


def _mask_pem(text: str) -> str:
    out, pos = [], 0
    for _ in range(5):
        head = _PEM_HEAD_RE.search(text, pos)
        if head is None:
            break
        foot = text.find(_PEM_FOOT, head.end())
        out.append(text[pos:head.end()] + " [redacted key material] ")
        pos = foot if foot >= 0 else len(text)
    out.append(text[pos:])
    return "".join(out)


def _redact_text(text: str) -> str:
    """Mask credential-looking pieces and e-mail addresses in free text."""
    out = _mask_pem(text[:4000])
    # Whole-token shapes first, so a later rule cannot mask only their first word.
    out = _JWT_RE.sub(lambda m: redact(m.group(0)), out)
    out = _KNOWN_KEY_RE.sub(lambda m: redact(m.group(0)), out)
    out = _BEARER_RE.sub(lambda m: m.group(1) + redact(m.group(2)), out)
    out = _USERINFO_RE.sub(lambda m: m.group(1) + redact(m.group(2)) + "@", out)
    out = _KV_SECRET_RE.sub(
        lambda m: m.group(1) + redact(m.group(2) or m.group(3) or m.group(4) or ""), out)
    out = _PASSWORD_IS_RE.sub(lambda m: m.group(1) + redact(m.group(2)), out)
    out = _EMAIL_RE.sub(lambda m: _mask_email(m.group(0)), out)
    return _TOKEN_RUN_RE.sub(_redact_run, out)


def _safe_text(text: str, limit: int) -> str:
    return clip(_redact_text(text), limit)


def _mask(value: str) -> str:
    """``redact`` for target-controlled text: the kept prefix is made printable too."""
    return clip(redact(value), 80)


def _safe_segment(segment: str) -> str:
    """One URL path segment; only its token-shaped pieces are masked.

    ``jquery-3.6.0.min.js`` and a slug of plain words keep their text,
    ``app.<long hash>.js`` keeps ``app`` and ``js``, and a segment that is one
    credential (a JWT, a known key prefix) is masked whole.
    """
    plain = unquote(segment)
    if len(plain) < 16:
        return segment
    if _JWT_RE.match(plain) or _KNOWN_KEY_RE.match(plain):
        return redact(segment)
    out = []
    for piece in segment.split("."):
        text = unquote(piece)
        masked = _looks_token(text) and not _SLUG_RE.fullmatch(text)
        out.append(redact(piece) if masked else piece)
    return ".".join(out)


def _safe_query(query: str, depth: int) -> str:
    out = []
    pairs = query.split("&")
    for pair in pairs[:100]:
        key, sep, val = pair.partition("=")
        if not sep:
            out.append(redact(key) if _looks_token(unquote(key)) else key)
            continue
        plain = unquote(val)
        if val and _secret_strength(unquote(key)):
            val = redact(val)
        elif _url_shaped(plain) and depth < 2:
            val = _safe_url(plain, MAX_URL_CHARS, depth + 1)
        elif _looks_token(plain):
            val = redact(val)
        elif "@" in plain and _EMAIL_FULL_RE.fullmatch(plain):
            val = _mask_email(plain)
        out.append(key + sep + val)
    if len(pairs) > 100:
        out.append("…")
    return "&".join(out)


def _safe_url(url: str, limit: int = 200, depth: int = 0) -> str:
    """A URL fit for evidence: userinfo dropped, token-like segments and values masked."""
    text = url[:MAX_URL_CHARS]
    scheme = _scheme(text)
    if scheme == "data":
        return clip(text.split(",", 1)[0], 60) + ",…"
    if scheme in ("javascript", "vbscript"):
        return scheme + ":…"
    if scheme in ("mailto", "tel", "sms", "callto"):
        return scheme + ":…"
    if scheme and scheme not in ("http", "https", "ws", "wss", "ftp"):
        return _safe_text(text, limit)
    try:
        parts = urlsplit(text)
    except ValueError:
        return _safe_text(text, limit)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "…@" + netloc.rsplit("@", 1)[1]
    path = "/".join(_safe_segment(seg) for seg in parts.path.split("/"))
    fragment = parts.fragment
    if "=" in fragment:
        fragment = _safe_query(fragment, depth)
    elif _looks_token(unquote(fragment)):
        fragment = redact(fragment)
    rebuilt = urlunsplit((parts.scheme, netloc, path, _safe_query(parts.query, depth), fragment))
    return clip(rebuilt, limit)


def _safe_key(key: object) -> str:
    """A JSON key as printable text; a key that is itself token-shaped is masked."""
    text = str(key)[:400]
    return redact(text) if _looks_token(text) else clip(text, 80)


# --- URL helpers ----------------------------------------------------------------------

def _scheme(url: str) -> str:
    match = _SCHEME_RE.match(url)
    return match.group(1).lower() if match else ""


def _clean_url(raw: str) -> str:
    return raw.strip(_URL_STRIP).translate(_URL_DROP)[:MAX_URL_CHARS]


def _resolve(base: str, raw: str) -> str:
    cleaned = _clean_url(raw)
    if not base:
        return cleaned
    try:
        return urljoin(base, cleaned)[:MAX_URL_CHARS]
    except ValueError:  # e.g. an unterminated IPv6 literal in target-controlled text
        return cleaned


def _origin(url: str) -> tuple | None:
    """``(scheme, host, port)`` for an absolute http(s) URL, else ``None``."""
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host:
        return None
    return scheme, host.rstrip(".").lower(), port or (443 if scheme == "https" else 80)


def _host_of(url: str) -> str:
    """Host of an http(s) or scheme-relative URL, else ``""``."""
    if url.startswith("//"):
        url = "https:" + url
    origin = _origin(url)
    return origin[1] if origin else ""


def _ip(host: str):
    if not host or not (host[0].isdigit() or ":" in host):
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _registrable(host: str) -> str:
    """Registrable domain of ``host`` by heuristic; there is no public-suffix list offline."""
    host = host.strip(".").lower()
    if not host or _ip(host) is not None or host.endswith(_FULL_HOST_SUFFIXES):
        return host
    labels = host.split(".")
    for size in (3, 2):
        suffix = ".".join(labels[-size:])
        if suffix in _MULTI_SUFFIXES or suffix in _TENANT_SUFFIXES:
            return ".".join(labels[-(size + 1):])
    return ".".join(labels[-2:])


def _host_category(host: str) -> str:
    """Why a host looks non-production or internal, or ``""`` when it does not."""
    host = host.strip(".").lower()
    if not host:
        return ""
    address = _ip(host)
    if address is not None:
        if address.is_loopback:
            return "loopback"
        if address.is_link_local:
            return "link-local"
        if address.is_private:
            return "private-ip"
        return "reserved-ip" if address.is_reserved or address.is_unspecified else ""
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback"
    labels = host.split(".")
    if len(labels) == 1:
        return "single-label"
    if labels[-1] in _INTERNAL_TLDS:
        return "internal-tld"
    site_labels = len(_registrable(host).split("."))
    for label in labels[:-site_labels] if site_labels < len(labels) else ():
        compact = label.replace("-", "").replace("_", "").rstrip("0123456789")
        if compact in _NONPROD_WORDS:
            return "non-production-name"
        for word in label.replace("_", "-").split("-"):
            if word.rstrip("0123456789") in _NONPROD_WORDS:
                return "non-production-name"
    return ""


class _Ref:
    """The page a document was served from; labels other URLs relative to it."""

    def __init__(self, page_url: str) -> None:
        self.url = page_url
        self.origin = _origin(page_url)
        self.scheme = self.origin[0] if self.origin else ""
        self.host = self.origin[1] if self.origin else ""
        self.site = _registrable(self.host) if self.host else ""
        self._cache: dict = {}

    def host_relation(self, host: str) -> str:
        if not host:
            return "relative"
        if not self.host:
            return "unknown"
        cached = self._cache.get(host)
        if cached is None:
            if host == self.host:
                cached = "internal"
            else:
                cached = "same-site" if _registrable(host) == self.site else "external"
            if len(self._cache) < 5000:
                self._cache[host] = cached
        return cached

    def relation(self, url: str) -> str:
        """internal | same-site | external | unknown | relative | other."""
        host = _host_of(url)
        if not host:
            return "other" if _scheme(url) or url.startswith("//") else "relative"
        return self.host_relation(host)


def _party(relation: str) -> str:
    """The first-party / third-party label used in signals for a URL relation."""
    return {
        "internal": "first-party",
        "relative": "first-party",
        "same-site": "first-party (same registrable domain, heuristic)",
        "external": "third-party (registrable-domain heuristic)",
    }.get(relation, "unknown (no page URL)")


# --- data model -----------------------------------------------------------------------

class _Record:
    """``repr()`` built from ``to_dict()``, so logging a record leaks nothing it masks."""

    def to_dict(self) -> dict:  # pragma: no cover - every record overrides it
        raise NotImplementedError

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.to_dict()!r})"


@dataclass(frozen=True, repr=False)
class MetaTag(_Record):
    key: str                      # lower-cased name / property / http-equiv / itemprop
    source: str                   # which attribute carried the key
    content: str                  # masked and bounded
    category: str                 # identity | policy | verification | token | social | other
    line: int = 0

    def to_dict(self) -> dict:
        return {"key": self.key, "source": self.source, "content": self.content,
                "category": self.category, "line": self.line}


@dataclass(frozen=True, repr=False)
class Alternate(_Record):
    href: str
    url: str
    hreflang: str = ""
    type: str = ""
    media: str = ""
    title: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"href": _safe_url(self.href, MAX_URL_CHARS), "url": _safe_url(self.url, MAX_URL_CHARS),
                "hreflang": self.hreflang, "type": self.type, "media": self.media,
                "title": self.title, "line": self.line}


@dataclass(frozen=True, repr=False)
class Resource(_Record):
    kind: str                     # one of RESOURCE_KINDS
    tag: str
    attr: str                     # attribute that carried the reference
    raw: str                      # as written (bounded)
    url: str                      # resolved against the effective base
    rel: tuple = ()
    type: str = ""
    as_type: str = ""             # the ``as`` attribute of a preload hint
    integrity: str = ""
    crossorigin: str | None = None    # None when the attribute is absent
    sandbox: str | None = None        # None when the attribute is absent
    has_srcdoc: bool = False
    line: int = 0

    @property
    def host(self) -> str:
        return _host_of(self.url)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "tag": self.tag, "attr": self.attr,
            "raw": _safe_url(self.raw, MAX_URL_CHARS), "url": _safe_url(self.url, MAX_URL_CHARS),
            "host": clip(self.host, 253), "rel": list(self.rel), "type": self.type,
            "as": self.as_type,
            "integrity": clip(self.integrity, 500),
            "crossorigin": self.crossorigin, "sandbox": self.sandbox,
            "has_srcdoc": self.has_srcdoc, "line": self.line,
        }


@dataclass(frozen=True, repr=False)
class Anchor(_Record):
    href: str                     # as written (bounded); scheme only for script/data URLs
    url: str                      # resolved against the effective base
    scheme: str = ""
    relation: str = ""            # internal | same-site | external | fragment | other | unknown
    rel: tuple = ()
    target: str = ""
    line: int = 0

    @property
    def blank_without_noopener(self) -> bool:
        return self.target == "_blank" and not {"noopener", "noreferrer"} & set(self.rel)

    def to_dict(self) -> dict:
        return {"href": _safe_url(self.href, MAX_URL_CHARS), "url": _safe_url(self.url, MAX_URL_CHARS),
                "scheme": self.scheme, "relation": self.relation, "rel": list(self.rel),
                "target": self.target, "line": self.line}


@dataclass(frozen=True, repr=False)
class Comment(_Record):
    excerpt: str                  # masked and bounded
    length: int                   # characters in the original comment
    classes: tuple = ()           # code | url | path | note | secret | internal | conditional
    secret_kinds: tuple = ()
    hosts: tuple = ()             # internal-looking hosts named in the comment
    line: int = 0

    @property
    def interesting(self) -> bool:
        return any(c != "conditional" for c in self.classes)

    def to_dict(self) -> dict:
        return {"excerpt": self.excerpt, "length": self.length, "classes": list(self.classes),
                "secret_kinds": list(self.secret_kinds), "hosts": list(self.hosts),
                "line": self.line}


@dataclass(frozen=True, repr=False)
class HiddenInput(_Record):
    name: str
    category: str                 # secret | json | url | identifier | token-shaped | config | other
    value: str                    # masked and bounded
    value_length: int = 0
    line: int = 0

    def to_dict(self) -> dict:
        return {"name": self.name, "category": self.category, "value": self.value,
                "value_length": self.value_length, "line": self.line}


@dataclass(frozen=True, repr=False)
class DataAttribute(_Record):
    name: str
    category: str                 # secret | json | url | identifier | token-shaped | config
    values: tuple = ()            # up to three distinct masked sample values
    count: int = 0                # occurrences of this attribute name in the document
    tags: tuple = ()
    line: int = 0                 # first occurrence

    def to_dict(self) -> dict:
        return {"name": self.name, "category": self.category, "values": list(self.values),
                "count": self.count, "tags": list(self.tags), "line": self.line}


@dataclass(frozen=True, repr=False)
class JsonIsland(_Record):
    kind: str                     # json-script | ld+json | importmap | state-assignment | attribute
    name: str                     # script id, variable or attribute name
    framework: str = ""
    script_type: str = ""
    size: int = 0                 # characters of the value
    parsed: bool = False
    top_type: str = ""            # object | array | string | number | boolean | null
    top_keys: tuple = ()          # top-level key names (bounded, never values)
    key_count: int = 0
    item_count: int = 0           # elements of a top-level array
    ld_types: tuple = ()
    sensitive: tuple = ()         # (key path, reason) pairs; values are never kept
    size_exact: bool = True
    line: int = 0

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "name": self.name, "framework": self.framework,
            "script_type": self.script_type, "size": self.size, "parsed": self.parsed,
            "top_type": self.top_type, "top_keys": list(self.top_keys),
            "key_count": self.key_count, "item_count": self.item_count,
            "ld_types": list(self.ld_types),
            "sensitive": [{"path": p, "reason": r} for p, r in self.sensitive],
            "size_exact": self.size_exact, "line": self.line,
        }


@dataclass(frozen=True, repr=False)
class Contact(_Record):
    kind: str                     # email | phone
    source: str                   # text | mailto | tel
    masked: str
    domain: str = ""              # mail domain of an address
    count: int = 1
    line: int = 0

    def to_dict(self) -> dict:
        return {"kind": self.kind, "source": self.source, "masked": self.masked,
                "domain": self.domain, "count": self.count, "line": self.line}


@dataclass(frozen=True, repr=False)
class FrameworkHint(_Record):
    name: str
    markers: tuple = ()           # e.g. "attr:ng-app", "tag:astro-island", "id:__next"
    count: int = 0
    version: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "markers": list(self.markers), "count": self.count,
                "version": self.version}


@dataclass(frozen=True, repr=False)
class FieldHint(_Record):
    tag: str
    type: str
    name: str
    category: str                 # password | payment | identity | otp | secret
    autocomplete: str | None = None       # None when the attribute is absent
    form_autocomplete: str | None = None
    line: int = 0

    @property
    def autocomplete_effective(self) -> str:
        own = self.autocomplete
        return own if own is not None else (self.form_autocomplete or "")

    def to_dict(self) -> dict:
        return {"tag": self.tag, "type": self.type, "name": self.name, "category": self.category,
                "autocomplete": self.autocomplete, "form_autocomplete": self.form_autocomplete,
                "line": self.line}


@dataclass(frozen=True, repr=False)
class DebugHint(_Record):
    kind: str                     # source-map | dev-server | debug-toolbar | debug-build |
    #                               development-environment | debug-flag
    evidence: str
    location: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"kind": self.kind, "evidence": self.evidence, "location": self.location,
                "line": self.line}


@dataclass(frozen=True, repr=False)
class HtmlIntel(_Record):
    """Everything ``extract_html`` read from one document."""

    base_url: str = ""
    base_href: str = ""
    effective_base: str = ""
    doctype: str = ""
    title: str = ""
    lang: str = ""
    charset: str = ""
    generator: str = ""
    meta: tuple = ()
    csp: tuple = ()               # policies delivered by <meta http-equiv>
    referrer_policy: str = ""
    robots: str = ""
    canonical: str = ""
    alternates: tuple = ()
    resources: tuple = ()
    anchors: tuple = ()
    comments: tuple = ()
    hidden_inputs: tuple = ()
    data_attributes: tuple = ()
    json_islands: tuple = ()
    contacts: tuple = ()
    frameworks: tuple = ()
    fields: tuple = ()
    debug_hints: tuple = ()
    stats: dict = field(default_factory=dict)
    truncated: bool = False
    limits_hit: tuple = ()
    notes: tuple = ()
    parse_error: str = ""

    def to_dict(self) -> dict:
        def many(items) -> list:
            return [item.to_dict() for item in items]

        return {
            "base_url": _safe_url(self.base_url, MAX_URL_CHARS),
            "base_href": _safe_url(self.base_href, MAX_URL_CHARS),
            "effective_base": _safe_url(self.effective_base, MAX_URL_CHARS),
            "doctype": self.doctype, "title": self.title, "lang": self.lang,
            "charset": self.charset, "generator": self.generator,
            "meta": many(self.meta), "csp": list(self.csp),
            "referrer_policy": self.referrer_policy, "robots": self.robots,
            "canonical": _safe_url(self.canonical, MAX_URL_CHARS),
            "alternates": many(self.alternates), "resources": many(self.resources),
            "anchors": many(self.anchors), "comments": many(self.comments),
            "hidden_inputs": many(self.hidden_inputs),
            "data_attributes": many(self.data_attributes),
            "json_islands": many(self.json_islands), "contacts": many(self.contacts),
            "frameworks": many(self.frameworks), "fields": many(self.fields),
            "debug_hints": many(self.debug_hints), "stats": dict(self.stats),
            "truncated": self.truncated, "limits_hit": list(self.limits_hit),
            "notes": list(self.notes), "parse_error": self.parse_error,
        }

    def __repr__(self) -> str:
        return (f"HtmlIntel(base_url={_safe_url(self.base_url)!r}, title={self.title!r}, "
                f"resources={len(self.resources)}, anchors={len(self.anchors)}, "
                f"comments={len(self.comments)}, json_islands={len(self.json_islands)})")


# --- classification of single items ---------------------------------------------------

def _meta_category(key: str) -> str:
    if key in ("content-security-policy", "content-security-policy-report-only", "referrer",
               "robots", "googlebot", "bingbot", "x-ua-compatible", "x-frame-options",
               "permissions-policy", "origin-trial", "refresh"):
        return "policy"
    if "verification" in key or "verify" in key or key.startswith("msvalidate"):
        return "verification"
    if _secret_strength(key) == 2:
        return "token"
    if key in ("generator", "application-name", "author", "copyright", "publisher", "owner",
               "designer", "apple-mobile-web-app-title", "og:site_name", "twitter:site",
               "twitter:creator", "fb:app_id", "version", "build", "revision", "release",
               "environment", "env", "csrf-param", "sentry-trace", "baggage"):
        return "identity"
    if key.startswith(("ajs-", "shopify-", "wp-", "build-", "git-", "app-", "x-")):
        return "identity"
    if key.startswith(("og:", "twitter:", "fb:", "al:", "article:")):
        return "social"
    return "other"


def _secret_kinds(text: str) -> tuple:
    """Which credential shapes a piece of free text contains."""
    kinds = []
    if _PEM_HEAD_RE.search(text):
        kinds.append("private-key")
    if _JWT_RE.search(text):
        kinds.append("jwt")
    if _KNOWN_KEY_RE.search(text):
        kinds.append("known-key-prefix")
    if _BEARER_RE.search(text):
        kinds.append("bearer")
    if _USERINFO_RE.search(text):
        kinds.append("url-credentials")
    for match in _KV_SECRET_RE.finditer(text):
        quoted = match.group(2) or match.group(3)
        value = quoted or match.group(4) or ""
        if value.lower().strip("<>{}[]$%*.") in _PLACEHOLDER_VALUES:
            continue
        shaped = any(c.isdigit() for c in value) or (value.lower() != value != value.upper()) \
            or any(not c.isalnum() for c in value)
        if (quoted and len(value) >= 4) or (len(value) >= 6 and shaped):
            kinds.append("credential-assignment")
            break
    if not kinds and any(_token_like(m.group(0)) and "/" not in m.group(0)
                         for m in _TOKEN_RUN_RE.finditer(text)):
        kinds.append("long-token")
    return tuple(kinds)


def _internal_hosts(text: str) -> tuple:
    """Internal-looking hosts and addresses named in free text (bounded, de-duplicated)."""
    found: list = []
    for match in _C_URL_RE.finditer(text):
        host = _host_of(match.group(0)) or _host_of("https:" + match.group(0).split(":", 1)[1])
        if host and _host_category(host) and host not in found:
            found.append(host)
        if len(found) >= 5:
            return tuple(found)
    for pattern in (_IPV4_IN_TEXT_RE, _C_INTERNAL_HOST_RE):
        for match in pattern.finditer(text):
            host = match.group(0).lower()
            if _host_category(host) and host not in found:
                found.append(host)
            if len(found) >= 5:
                return tuple(found)
    return tuple(found)


def _make_comment(data: str, line: int) -> Comment:
    text = data[:MAX_COMMENT_CHARS]
    head = text.lstrip()[:10].lower()
    conditional = head.startswith("[if ") or head.startswith("<![endif") or "<![endif]" in text
    classes = []
    if conditional:
        classes.append("conditional")
    elif _C_TAG_RE.search(text) or _C_CODE_RE.search(text):
        classes.append("code")
    if _C_URL_RE.search(text):
        classes.append("url")
    if _C_PATH_RE.search(text) and not conditional:
        classes.append("path")
    if _C_NOTE_RE.search(text):
        classes.append("note")
    kinds = _secret_kinds(text)
    if kinds:
        classes.append("secret")
    hosts = _internal_hosts(text)
    if hosts:
        classes.append("internal")
    return Comment(excerpt=_safe_text(text, MAX_COMMENT_EXCERPT), length=len(data),
                   classes=tuple(classes), secret_kinds=kinds,
                   hosts=tuple(clip(h, 100) for h in hosts), line=line)


def _json_brief(value: str) -> str:
    """One line describing a small JSON attribute value without showing its values."""
    shape = "object" if value[0] == "{" else "array"
    keys: list = []
    if len(value) <= 20000:
        try:
            parsed = json.loads(value)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            keys = [_safe_key(k) for k in list(parsed)[:8]]
    suffix = f", keys: {', '.join(keys)}" if keys else ""
    return clip(f"JSON {shape}, {len(value)} chars{suffix}", 200)


def _classify_value(name: str, value: str) -> tuple:
    """``(category, masked value)`` for a hidden input or ``data-*`` value; ``("", "")`` if dull."""
    text = value.strip()
    if not text:
        return "", ""
    strength = _secret_strength(name)
    if strength == 2 or (strength == 1 and len(text) >= 8):
        return "secret", _mask(text[:MAX_ATTR_CHARS])
    head = text[:MAX_URL_CHARS]
    if _JWT_RE.match(head) or _KNOWN_KEY_RE.match(head):
        return "secret", _mask(head)
    if text[0] in "{[" and len(text) >= 2 and text[-1] in "}]":
        return "json", _json_brief(text)
    if _url_shaped(head):
        return "url", _safe_url(head, 200)
    tokens = _tokens(name)
    if _UUID_RE.fullmatch(head):
        return "identifier", head
    if _looks_token(head):
        return "token-shaped", _mask(head)
    if tokens & _ID_WORDS and len(head) <= 80 and not any(c.isspace() for c in head):
        return "identifier", clip(head, 80)
    if tokens & _CONFIG_WORDS:
        return "config", _safe_text(head, 80)
    return "", ""


def _field_category(ftype: str, name: str, autocomplete: str) -> str:
    if ftype == "password":
        return "password"
    by_token = _FIELD_AUTOCOMPLETE.get(autocomplete.split(" ")[-1] if autocomplete else "")
    if by_token:
        return by_token
    tokens = _tokens(name)
    compact = "".join(sorted(tokens, key=name.lower().find)) if tokens else ""
    for category, words in _FIELD_WORDS.items():
        if tokens & words or compact in words:
            return category
    return ""


# --- JSON islands ---------------------------------------------------------------------

def _value_reason(value: str) -> str:
    """Why a string value deserves a look, judged without keeping it."""
    head = value[:MAX_URL_CHARS]
    if head[:8].lower().startswith(("http://", "https://", "ws://", "wss://", "//")):
        probe = head if head.startswith(("//", "http", "HTTP")) else "https:" + head.split(":", 1)[1]
        category = _host_category(_host_of(probe))
        return f"internal-url ({category})" if category else ""
    if _JWT_RE.match(head):
        return "jwt-shaped-value"
    if _KNOWN_KEY_RE.match(head):
        return "known-key-prefix-value"
    return ""


def _key_reason(key: str, value: object) -> str:
    if value is None or isinstance(value, bool) or value == "" or value == [] or value == {}:
        return ""
    if _sensitive_key_name(key):
        return "credential-like-name"
    return _value_reason(value) if isinstance(value, str) else ""


def _walk_sensitive(root: object) -> tuple:
    """Paths of keys that look sensitive in parsed JSON; bounded, values never kept."""
    found: dict = {}
    stack = [("", root, 0)]
    nodes = 0
    while stack and nodes < MAX_JSON_NODES and len(found) < MAX_SENSITIVE_KEYS:
        path, node, depth = stack.pop()
        nodes += 1
        if depth >= MAX_JSON_DEPTH:
            continue
        children = []
        if isinstance(node, dict):
            for index, (key, value) in enumerate(node.items()):
                if index >= 400:
                    break
                label = _safe_key(key)
                child = f"{path}.{label}" if path else label
                reason = _key_reason(str(key), value)
                if reason and len(found) < MAX_SENSITIVE_KEYS:
                    found.setdefault(clip(child, 160), reason)
                if isinstance(value, (dict, list)):
                    children.append((child[:400], value, depth + 1))
        elif isinstance(node, list):
            child = path + "[]"
            for value in node[:30]:
                if isinstance(value, (dict, list)):
                    children.append((child[:400], value, depth + 1))
                elif isinstance(value, str):
                    reason = _value_reason(value)
                    if reason and len(found) < MAX_SENSITIVE_KEYS:
                        found.setdefault(clip(child, 160), reason)
        stack.extend(reversed(children))
    return tuple(sorted(found.items()))


def _ld_types(value: object) -> tuple:
    nodes = value if isinstance(value, list) else [value]
    out: list = []
    for node in nodes[:20]:
        if not isinstance(node, dict):
            continue
        graph = node.get("@graph")
        for item in [node] + (graph[:20] if isinstance(graph, list) else []):
            kind = item.get("@type") if isinstance(item, dict) else None
            for name in (kind if isinstance(kind, list) else [kind])[:5]:
                if isinstance(name, str) and clip(name, 60) not in out:
                    out.append(clip(name, 60))
    return tuple(out[:10])


def _island(kind: str, name: str, script_type: str, size: int, parsed: bool, value: object,
            raw: str, line: int, size_exact: bool = True) -> JsonIsland:
    """Build the record for one blob; ``raw`` is only scanned for key names when unparsed."""
    top_type, top_keys, key_count, item_count, sensitive, ld_types = "", (), 0, 0, (), ()
    if parsed:
        if isinstance(value, dict):
            top_type, key_count = "object", len(value)
            top_keys = tuple(_safe_key(k) for k in list(value)[:MAX_ISLAND_KEYS])
        elif isinstance(value, list):
            top_type, item_count = "array", len(value)
        elif isinstance(value, bool):
            top_type = "boolean"
        elif value is None:
            top_type = "null"
        else:
            top_type = "string" if isinstance(value, str) else "number"
        sensitive = _walk_sensitive(value)
        if kind == "ld+json":
            ld_types = _ld_types(value)
    elif raw:
        names: dict = {}
        for count, match in enumerate(_UNPARSED_KEY_RE.finditer(raw)):
            if count >= 20000 or len(names) >= MAX_SENSITIVE_KEYS:
                break
            key = match.group(1)
            if key not in names and _sensitive_key_name(key):
                names[key] = "credential-like-name (unparsed)"
        sensitive = tuple(sorted((_safe_key(k), r) for k, r in names.items()))
    return JsonIsland(
        kind=kind, name=clip(name, 80), framework=_ISLAND_FRAMEWORKS.get(name.lower(), ""),
        script_type=clip(script_type, 80), size=size, parsed=parsed, top_type=top_type,
        top_keys=top_keys, key_count=key_count, item_count=item_count, ld_types=ld_types,
        sensitive=sensitive, size_exact=size_exact, line=line)


def _loads(text: str):
    """``(parsed, value)`` for JSON text; never raises on hostile nesting or numbers."""
    try:
        return True, json.loads(text)
    except (ValueError, RecursionError):
        return False, None


def _js_string_end(text: str, start: int, limit: int) -> int:
    """Index of the quote closing the string literal that opens at ``start``, or -1."""
    quote = text[start]
    pos = start + 1
    while True:
        found = text.find(quote, pos, limit)
        if found < 0:
            return -1
        back = found - 1
        while back > start and text[back] == "\\":
            back -= 1
        if (found - 1 - back) % 2 == 0:
            return found
        pos = found + 1


def _js_unescape(match: re.Match) -> str:
    body = match.group(1)
    if len(body) > 1:
        return chr(int(body[1:], 16))
    return _JS_ESCAPES.get(body, body)


def _js_value_end(text: str, start: int, limit: int) -> tuple:
    """``(end, balanced)`` of the JavaScript expression at ``start``, by a bracket scan."""
    depth = 0
    for match in _JS_TOKEN_RE.finditer(text, start, limit):
        char = match.group(0)[0]
        if char in "{[(":
            depth += 1
        elif char in "}])":
            depth -= 1
            if depth <= 0:
                return (match.end() if depth == 0 else match.start()), True
        elif char in ";\n" and depth == 0 and match.start() > start:
            return match.start(), True
    return limit, False


# --- tokeniser ------------------------------------------------------------------------

class _Collector(HTMLParser):
    """Collects raw records; URL resolution happens after the parse."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.limits: set = set()
        self.elements = 0
        self.doctype = ""
        self.lang: str | None = None
        self.charset = ""
        self.title: str | None = None
        self.base_href: str | None = None
        self.generator: str | None = None
        self.referrer: str | None = None
        self.robots: str | None = None
        self.canonical: str | None = None
        self.csp: list = []
        self.meta: list = []
        self.meta_total = 0
        self.alternates: list = []
        self.resources: list = []
        self.resource_total = 0
        self.anchors: list = []
        self.anchor_total = 0
        self.other_schemes: dict = {}
        self.comments: list = []
        self.comment_total = 0
        self.comment_chars = 0
        self.hidden: list = []
        self.hidden_total = 0
        self.data_attrs: dict = {}
        self.data_attr_total = 0
        self.islands: list = []
        self.contacts: dict = {}
        self.frameworks: dict = {}
        self.fields: list = []
        self.hints: list = []
        self.inline_scripts = 0
        self.inline_script_chars = 0
        self.inline_styles = 0
        self.inline_templates = 0
        self.text_chars = 0
        self._rcdata: str | None = None
        self._title_parts: list | None = None
        self._raw_tag: str | None = None
        self._raw_attrs: dict = _NO_ATTRS
        self._raw_line = 0
        self._raw_parts: list = []
        self._svg_depth = 0
        self._media_depth = 0
        self._form_autocomplete: str | None = None
        self._plain_comments = 0
        self._data_names: dict = {}
        self._attr_islands: dict = {}
        self._hint_cache: dict = {}
        self._assignments = 0
        self._assign_candidates = 0
        self._text_budget = MAX_TEXT_SCAN_CHARS
        self._comment_budget = MAX_COMMENT_SCAN_CHARS
        self._script_budget = MAX_SCRIPT_SCAN_CHARS
        self._bracket_budget = MAX_BRACKET_SCAN_CHARS
        self._parse_budget = MAX_PARSE_BUDGET_CHARS
        self._name_budget = MAX_NAME_SCAN_CHARS

    # HTMLParser hooks ---------------------------------------------------------------

    def handle_starttag(self, tag: str, attrs: list) -> None:
        self.elements += 1
        if self._rcdata is not None:
            return  # RCDATA content: older tokenisers still report markup inside it
        if self._raw_tag is not None:
            self._finish_raw()
        handler = _HANDLERS.get(tag)
        if not attrs:
            if handler is not None:
                handler(self, tag, _NO_ATTRS)
            elif "-" in tag:
                self._tag_hint(tag)
            return
        a: dict = {}
        if len(attrs) > MAX_ATTRS_PER_TAG:
            self.limits.add("attributes")
            attrs = attrs[:MAX_ATTRS_PER_TAG]
        for name, value in attrs:
            if name in a:
                continue  # browsers keep the first of duplicated attributes
            if value is None:
                value = ""
            elif _LT in value:
                value = value.replace(_LT, "<")
            first = name[:1]
            if first == "d" and name.startswith("data-"):
                self._data_attr(tag, name, value)
            elif first == "w" and name in _STATE_ATTRS:
                self._attr_island(name, value)
            if first in _FW_BY_FIRST:
                self._attr_hint(name, value)
            a[name] = value[:MAX_ATTR_CHARS] if len(value) > MAX_ATTR_CHARS else value
        marker = a.get("id")
        if marker and marker in _FW_IDS:
            self._framework(_FW_IDS[marker], "id:" + marker)
        if handler is not None:
            handler(self, tag, a)
        elif "-" in tag:
            self._tag_hint(tag)

    def handle_endtag(self, tag: str) -> None:
        if self._raw_tag is not None:
            if tag == self._raw_tag:
                self._finish_raw()
            return
        if self._rcdata is not None:
            if tag == self._rcdata:
                self._finish_rcdata()
            return
        if tag == "form":
            self._form_autocomplete = None
        elif tag in ("audio", "video"):
            self._media_depth = max(self._media_depth - 1, 0)
        elif tag == "svg":
            self._svg_depth = max(self._svg_depth - 1, 0)

    def handle_data(self, data: str) -> None:
        if self._raw_tag is not None:
            self._raw_parts.append(data)
            return
        if self._rcdata is not None:
            if self._title_parts is not None and len(self._title_parts) < 50:
                self._title_parts.append(data[:MAX_TITLE_CHARS * 4])
            return
        size = len(data)
        self.text_chars += size
        if size < 6 or self._text_budget <= 0:
            return
        if size > self._text_budget:
            data = data[:self._text_budget]
            self.limits.add("text")
        self._text_budget -= len(data)
        if "@" in data:
            self._scan_emails(data)
        self._scan_phones(data)

    def handle_comment(self, data: str) -> None:
        if self._rcdata is not None or self._raw_tag is not None:
            return
        self.comment_total += 1
        self.comment_chars += len(data)
        if self.comment_total > MAX_COMMENTS_SCANNED or len(self.comments) >= MAX_COMMENTS:
            self.limits.add("comments")
            return
        if not data.strip():
            return
        if self._comment_budget <= 0:
            self.limits.add("comments")
            return
        self._comment_budget -= min(len(data), MAX_COMMENT_CHARS)
        if _LT in data:
            data = data.replace(_LT, "<")
        comment = _make_comment(data, self.getpos()[0])
        if not comment.interesting:
            if self._plain_comments >= MAX_PLAIN_COMMENTS:
                self.limits.add("comments")
                return
            self._plain_comments += 1
        self.comments.append(comment)

    def handle_decl(self, decl: str) -> None:
        if not self.doctype and decl[:7].lower() == "doctype":
            self.doctype = clip(decl, 120)

    def finish(self, tail: str, parsed_cleanly: bool = True) -> None:
        """Close whatever is still open; ``tail`` is the text after the last ``>``."""
        if self._raw_tag is not None:
            # Older tokenisers keep the content of an unclosed raw-text element in
            # their buffer instead of reporting it; newer ones leave the buffer empty.
            # After a tokeniser failure the buffer is the whole document, so it is
            # only read when the parse ended normally.
            rest = getattr(self, "rawdata", "") if parsed_cleanly else ""
            if isinstance(rest, str) and rest:
                self._raw_parts.append(rest)
            if tail:
                self._raw_parts.append(tail)
            self._finish_raw()
        elif self._rcdata is not None:
            if tail and self._title_parts is not None and len(self._title_parts) < 50:
                self._title_parts.append(unescape(tail[:MAX_TITLE_CHARS * 4]))
            self._finish_rcdata()
        elif tail:
            self.handle_data(unescape(tail[:MAX_TEXT_SCAN_CHARS]))

    # element handlers ---------------------------------------------------------------

    def _h_html(self, tag: str, a: dict) -> None:
        if self.lang is None:
            lang = a.get("lang") or a.get("xml:lang")
            if lang:
                self.lang = clip(lang, 35)

    def _h_base(self, tag: str, a: dict) -> None:
        if self.base_href is None and a.get("href", "").strip():
            self.base_href = a["href"][:MAX_URL_CHARS]

    def _h_title(self, tag: str, a: dict) -> None:
        self._rcdata = "title"
        self._title_parts = [] if self.title is None and not self._svg_depth else None

    def _h_textarea(self, tag: str, a: dict) -> None:
        self._rcdata = "textarea"
        self._title_parts = None
        self._field("textarea", a)

    def _h_svg(self, tag: str, a: dict) -> None:
        self._svg_depth += 1

    def _h_form(self, tag: str, a: dict) -> None:
        value = a.get("autocomplete")
        self._form_autocomplete = None if value is None else clip(value.strip().lower(), 40)

    def _h_meta(self, tag: str, a: dict) -> None:
        if "charset" in a and not self.charset:
            self.charset = clip(a["charset"], 40)
        for source in ("name", "property", "http-equiv", "itemprop"):
            key = a.get(source)
            if key:
                break
        else:
            return
        key = clip(key.strip().lower(), 120)
        if not key:
            return
        content = a.get("content", "")
        self.meta_total += 1
        if key == "generator" and self.generator is None:
            self.generator = _safe_text(content, 200)
        elif key == "referrer" and self.referrer is None:
            self.referrer = _safe_text(content.strip().lower(), 80)
        elif key == "robots" and self.robots is None:
            self.robots = _safe_text(content.strip().lower(), 200)
        elif key == "content-security-policy" and source == "http-equiv" and len(self.csp) < 5:
            self.csp.append(clip(content, MAX_CSP_CHARS))
        if len(self.meta) >= MAX_META:
            self.limits.add("meta")
            return
        category = _meta_category(key)
        if category == "token":
            shown = _mask(content.strip()[:MAX_META_CONTENT])
        elif key in _RAW_POLICY_KEYS:
            # A policy is reviewed as written; masking would break its hash sources.
            shown = clip(content, MAX_META_CONTENT)
        elif category == "policy":
            # e.g. a refresh target: a URL that may carry a token in its query.
            shown = _safe_text(content, MAX_META_CONTENT)
        elif _url_shaped(content.strip()):
            shown = _safe_url(content.strip(), MAX_META_CONTENT)
        elif _looks_token(content):
            shown = _mask(content.strip()[:MAX_META_CONTENT])
        else:
            shown = _safe_text(content, MAX_META_CONTENT)
        self.meta.append(MetaTag(key=key, source=source, content=shown, category=category,
                                 line=self.getpos()[0]))

    def _h_link(self, tag: str, a: dict) -> None:
        href = a.get("href", "")
        if not href.strip():
            return
        rel = _rel(a)
        if "canonical" in rel:
            if self.canonical is None:
                self.canonical = href[:MAX_URL_CHARS]
            return
        if "alternate" in rel and "stylesheet" not in rel:
            if len(self.alternates) >= MAX_ALTERNATES:
                self.limits.add("alternates")
                return
            self.alternates.append((
                href[:MAX_URL_CHARS], clip(a.get("hreflang", ""), 35), clip(a.get("type", ""), 80),
                clip(a.get("media", ""), 80), _safe_text(a.get("title", ""), 120),
                self.getpos()[0]))
            return
        if "stylesheet" in rel:
            kind = "stylesheet"
        elif "manifest" in rel:
            kind = "manifest"
        elif _ICON_RELS & set(rel):
            kind = "favicon"
        elif "preload" in rel or "modulepreload" in rel:
            kind = "preload"
        elif "prefetch" in rel or "prerender" in rel:
            kind = "prefetch"
        elif "preconnect" in rel:
            kind = "preconnect"
        elif "dns-prefetch" in rel:
            kind = "dns-prefetch"
        else:
            kind = "link"
        self._resource(kind, tag, "href", href, a, rel)

    def _h_script(self, tag: str, a: dict) -> None:
        src = a.get("src", "")
        if src.strip():
            self._resource("script", tag, "src", src, a)
        self._raw_tag, self._raw_attrs, self._raw_parts = "script", a, []
        self._raw_line = self.getpos()[0]

    def _h_style(self, tag: str, a: dict) -> None:
        self._raw_tag, self._raw_attrs, self._raw_parts = "style", a, []
        self._raw_line = self.getpos()[0]

    def _h_a(self, tag: str, a: dict) -> None:
        href = a.get("href")
        if href is None:
            return
        self.anchor_total += 1
        cleaned = _clean_url(href)
        scheme = _scheme(cleaned)
        if scheme == "mailto":
            self._mailto(cleaned)
        elif scheme in ("tel", "sms", "callto"):
            self._tel(cleaned)
        if scheme and scheme not in ("http", "https"):
            if scheme in self.other_schemes or len(self.other_schemes) < 30:
                self.other_schemes[scheme] = self.other_schemes.get(scheme, 0) + 1
            else:
                self.limits.add("other_schemes")
            if scheme in ("mailto", "tel", "sms", "callto", "javascript", "vbscript", "data"):
                cleaned = scheme + ":"  # the body is contact data or code, never kept
        if len(self.anchors) >= MAX_ANCHORS:
            self.limits.add("anchors")
            return
        self.anchors.append((cleaned, scheme, _rel(a),
                             clip(a.get("target", "").strip().lower(), 40), self.getpos()[0]))

    def _h_img(self, tag: str, a: dict) -> None:
        for attr in ("src", "data-src"):
            value = a.get(attr, "")
            if value.strip():
                self._resource("image", tag, attr, value, a)
        self._srcset(tag, a, "image")

    def _h_source(self, tag: str, a: dict) -> None:
        kind = "media" if self._media_depth else "image"
        if a.get("src", "").strip():
            self._resource(kind, tag, "src", a["src"], a)
        self._srcset(tag, a, kind)

    def _h_media(self, tag: str, a: dict) -> None:
        self._media_depth += 1
        if a.get("src", "").strip():
            self._resource("media", tag, "src", a["src"], a)
        if a.get("poster", "").strip():
            self._resource("image", tag, "poster", a["poster"], a)

    def _h_track(self, tag: str, a: dict) -> None:
        if a.get("src", "").strip():
            self._resource("media", tag, "src", a["src"], a)

    def _h_iframe(self, tag: str, a: dict) -> None:
        if a.get("src", "").strip() or "srcdoc" in a:
            self._resource("iframe", tag, "src", a.get("src", ""), a)

    def _h_object(self, tag: str, a: dict) -> None:
        if a.get("data", "").strip():
            self._resource("object", tag, "data", a["data"], a)

    def _h_embed(self, tag: str, a: dict) -> None:
        if a.get("src", "").strip():
            self._resource("embed", tag, "src", a["src"], a)

    def _h_input(self, tag: str, a: dict) -> None:
        ftype = clip(a.get("type", "text").strip().lower(), 30) or "text"
        if ftype == "hidden":
            self.hidden_total += 1
            if len(self.hidden) >= MAX_HIDDEN_INPUTS:
                self.limits.add("hidden_inputs")
                return
            name = a.get("name") or a.get("id") or ""
            value = a.get("value", "")
            category, shown = _classify_value(name, value)
            if not category:
                category, shown = "other", _safe_text(value, 80)
            self.hidden.append(HiddenInput(name=clip(name, 120), category=category, value=shown,
                                           value_length=len(value), line=self.getpos()[0]))
            return
        if ftype == "image" and a.get("src", "").strip():
            self._resource("image", tag, "src", a["src"], a)
        self._field(ftype, a)

    # records ------------------------------------------------------------------------

    def _resource(self, kind: str, tag: str, attr: str, raw: str, a: dict, rel: tuple = ()) -> None:
        self.resource_total += 1
        if len(self.resources) >= MAX_RESOURCES:
            self.limits.add("resources")
            return
        crossorigin = a.get("crossorigin")
        sandbox = a.get("sandbox")
        self.resources.append({
            "kind": kind, "tag": tag, "attr": attr, "raw": raw[:MAX_URL_CHARS], "rel": rel,
            "type": clip(a.get("type", "").strip().lower(), 80),
            "as_type": clip(a.get("as", "").strip().lower(), 30),
            "integrity": a.get("integrity", "").strip()[:600],
            "crossorigin": None if crossorigin is None else clip(crossorigin.strip().lower(), 30),
            "sandbox": None if sandbox is None else clip(sandbox.strip().lower(), 300),
            "has_srcdoc": "srcdoc" in a, "line": self.getpos()[0],
        })

    def _srcset(self, tag: str, a: dict, kind: str) -> None:
        for attr in ("srcset", "data-srcset"):
            value = a.get(attr, "")
            if not value.strip():
                continue
            seen = 0
            for token in value[:MAX_ATTR_CHARS].split():
                token = token.strip(",")
                if not token or _SRCSET_DESCRIPTOR_RE.fullmatch(token):
                    continue
                self._resource(kind, tag, attr, token, a)
                seen += 1
                if seen >= 8:
                    break

    def _field(self, ftype: str, a: dict) -> None:
        name = a.get("name") or a.get("id") or ""
        raw_auto = a.get("autocomplete")
        autocomplete = None if raw_auto is None else clip(raw_auto.strip().lower(), 60)
        category = _field_category(ftype, name, autocomplete or "")
        if not category:
            return
        if len(self.fields) >= MAX_FIELDS:
            self.limits.add("fields")
            return
        self.fields.append(FieldHint(
            tag="textarea" if ftype == "textarea" else "input", type=ftype, name=clip(name, 120),
            category=category, autocomplete=autocomplete,
            form_autocomplete=self._form_autocomplete, line=self.getpos()[0]))

    def _framework(self, name: str, marker: str, version: str = "") -> None:
        rec = self.frameworks.get(name)
        if rec is None:
            rec = self.frameworks[name] = {"markers": [], "count": 0, "version": ""}
        rec["count"] += 1
        if len(rec["markers"]) < 5 and marker not in rec["markers"]:
            rec["markers"].append(clip(marker, 60))
        if version and not rec["version"]:
            rec["version"] = clip(version, 30)

    def _attr_hint(self, name: str, value: str) -> None:
        cache = self._hint_cache
        fw = cache.get(name)
        if fw is None:
            fw = _FW_EXACT.get(name, "")
            if not fw:
                for prefix, label in _FW_BY_FIRST.get(name[:1], ()):
                    if name.startswith(prefix):
                        fw = label
                        break
            if len(cache) < 3000:
                cache[name] = fw
        if fw and (name != "data-page" or value.lstrip()[:1] == "{"):
            marker = name if name in _FW_EXACT else name[:24]
            self._framework(fw, "attr:" + marker, value if name == "ng-version" else "")

    def _tag_hint(self, tag: str) -> None:
        fw = _FW_TAGS.get(tag)
        if fw is None:
            for prefix, label in _FW_TAG_PREFIXES:
                if tag.startswith(prefix):
                    fw = label
                    break
        if fw:
            self._framework(fw, "tag:" + clip(tag, 40))

    def _data_attr(self, tag: str, name: str, value: str) -> None:
        self.data_attr_total += 1
        if len(value) >= 64 and value[:1] in "{[":
            self._attr_island(name, value)
        rec = self.data_attrs.get(name)
        if rec is None:
            known = self._data_names
            if name in known:
                return
            # Once either cap is reached new names are not classified at all, so a
            # page made of distinct attribute names cannot buy unbounded work.
            if len(known) >= MAX_DATA_NAMES_SEEN or len(self.data_attrs) >= MAX_DATA_ATTRIBUTES:
                self.limits.add("data_attributes")
                return
            category, shown = ("", "") if name in _DULL_DATA_NAMES else _classify_value(name, value)
            if not category:
                # Remember dull names only when the value could not make them interesting.
                if not value.strip() or name in _DULL_DATA_NAMES:
                    known[name] = True
                return
            self.data_attrs[name] = {"category": category, "values": [shown], "count": 1,
                                     "tags": [clip(tag, 30)], "line": self.getpos()[0]}
            return
        rec["count"] += 1
        if len(rec["values"]) < 3:
            category, shown = _classify_value(name, value)
            if category and shown not in rec["values"]:
                rec["values"].append(shown)
        if len(rec["tags"]) < 3 and clip(tag, 30) not in rec["tags"]:
            rec["tags"].append(clip(tag, 30))

    def _attr_island(self, name: str, value: str) -> None:
        text = value.strip()
        if len(text) < 2 or text[0] not in "{[":
            return
        seen = self._attr_islands.get(name, 0)
        if seen >= MAX_ISLANDS_PER_ATTR or len(self._attr_islands) >= 200:
            return
        if len(self.islands) >= MAX_ISLANDS:
            self.limits.add("json_islands")
            return
        self._attr_islands[name] = seen + 1
        parsed, parsed_value = self._parse(text)
        self.islands.append(_island("attribute", name, "", len(text), parsed, parsed_value,
                                    self._name_scan(text, parsed), self.getpos()[0]))

    def _parse(self, text: str) -> tuple:
        if len(text) > MAX_ISLAND_PARSE_CHARS or len(text) > self._parse_budget:
            self.limits.add("json_parse")
            return False, None
        self._parse_budget -= len(text)
        return _loads(text)

    def _name_scan(self, text: str, parsed: bool) -> str:
        """The slice of an unparsed blob that may still be scanned for key names."""
        if parsed or self._name_budget <= 0:
            return ""
        piece = text[:min(200_000, self._name_budget)]
        self._name_budget -= len(piece)
        return piece

    # contacts -----------------------------------------------------------------------

    def _contact(self, kind: str, key: str, source: str, masked: str, domain: str = "") -> None:
        rec = self.contacts.get((kind, key))
        if rec is not None:
            rec[3] += 1
            return
        if len(self.contacts) >= MAX_CONTACTS:
            self.limits.add("contacts")
            return
        self.contacts[(kind, key)] = [source, masked, domain, 1, self.getpos()[0]]

    def _scan_emails(self, data: str) -> None:
        for match in _EMAIL_RE.finditer(data):
            address = match.group(0)
            domain = address.rsplit("@", 1)[1].lower()
            tld = domain.rsplit(".", 1)[-1]
            if not tld.isalpha() or len(tld) < 2 or tld in _FILE_TLDS:
                continue
            self._contact("email", address.lower(), "text", _mask_email(address), clip(domain, 80))

    def _scan_phones(self, data: str) -> None:
        for match in _PHONE_RE.finditer(data):
            raw = match.group(1)
            digits = "".join(c for c in raw if c.isdigit())
            plus = raw.startswith("+")
            if not (8 <= len(digits) <= 15) or (not plus and len(digits) < 9):
                continue
            if not plus:
                if _IPV4_SHAPE_RE.fullmatch(raw) or not any(c in raw for c in " -()"):
                    continue
                if _DATE_SHAPE_RE.match(raw):
                    continue  # "2024-01-15 12" is a timestamp, not a number to call
            self._contact("phone", digits, "text", _mask_phone(digits, plus))

    def _mailto(self, href: str) -> None:
        body = unquote(href[7:].split("?", 1)[0])[:600]
        for part in body.replace(";", ",").split(",")[:5]:
            address = part.strip()
            if _EMAIL_FULL_RE.fullmatch(address):
                self._contact("email", address.lower(), "mailto", _mask_email(address),
                              clip(address.rsplit("@", 1)[1].lower(), 80))

    def _tel(self, href: str) -> None:
        body = unquote(href.split(":", 1)[1])[:60].split(";", 1)[0].split("?", 1)[0]
        digits = "".join(c for c in body if c.isdigit())
        if 3 <= len(digits) <= 15:
            self._contact("phone", digits, "tel", _mask_phone(digits, body.lstrip().startswith("+")))

    # raw-text elements --------------------------------------------------------------

    def _finish_rcdata(self) -> None:
        if self._rcdata == "title" and self._title_parts is not None:
            self.title = _safe_text(" ".join("".join(self._title_parts).split()), MAX_TITLE_CHARS)
        self._rcdata = None
        self._title_parts = None

    def _finish_raw(self) -> None:
        tag, attrs, line = self._raw_tag, self._raw_attrs, self._raw_line
        text = "".join(self._raw_parts)
        self._raw_tag, self._raw_attrs, self._raw_parts = None, _NO_ATTRS, []
        if _LT in text:
            text = text.replace(_LT, "<")
        if tag == "style":
            self.inline_styles += 1
            self._source_maps(text[:max(self._script_budget, 0)], "inline style", line)
            return
        if attrs.get("src", "").strip() or not text.strip():
            return
        self.inline_scripts += 1
        self.inline_script_chars += len(text)
        stype = attrs.get("type", "").split(";", 1)[0].strip().lower()[:80]
        if "json" in stype or stype in ("importmap", "speculationrules"):
            self._json_script(text, stype, attrs, line)
        elif stype in _JS_TYPES:
            self._inline_js(text, line)
        else:
            self.inline_templates += 1

    def _json_script(self, text: str, stype: str, attrs: dict, line: int) -> None:
        if len(self.islands) >= MAX_ISLANDS:
            self.limits.add("json_islands")
            return
        body = text.strip()
        if body.startswith("<!--"):
            body = body[4:].rsplit("-->", 1)[0].strip()
        name = attrs.get("id") or attrs.get("data-drupal-selector") or attrs.get("class") or ""
        if "ld+json" in stype:
            kind = "ld+json"
        else:
            kind = "importmap" if stype == "importmap" else "json-script"
        parsed, value = self._parse(body)
        island = _island(kind, name, stype, len(body), parsed, value,
                         self._name_scan(body, parsed), line)
        self.islands.append(island)
        if island.framework:
            self._framework(island.framework, "island:" + island.name[:40])

    def _inline_js(self, text: str, line: int) -> None:
        if self._script_budget <= 0:
            self.limits.add("inline_scripts")
            return
        if len(text) > self._script_budget:
            text = text[:self._script_budget]
            self.limits.add("inline_scripts")
        self._script_budget -= len(text)
        self._source_maps(text, "inline script", line)
        for marker, kind, label in _DEV_MARKERS:
            if marker in text:
                self._hint(kind, label, "inline script", line)
        match = _ENV_DEV_RE.search(text)
        if match:
            self._hint("development-environment", f"environment set to {match.group(1).lower()!r}",
                       "inline script", line + text.count("\n", 0, match.start()))
        match = _DEBUG_FLAG_RE.search(text)
        if match:
            self._hint("debug-flag", "debug flag set to true", "inline script",
                       line + text.count("\n", 0, match.start()))
        pos = 0
        while self._assignments < MAX_STATE_ASSIGNMENTS and len(self.islands) < MAX_ISLANDS:
            if self._assign_candidates >= MAX_ASSIGN_CANDIDATES:
                self.limits.add("state_assignments")
                break
            match = _ASSIGN_RE.search(text, pos)
            if match is None:
                break
            self._assign_candidates += 1
            pos = match.end()
            name = match.group(1) or match.group(2) or match.group(3)
            if match.group(3) is None and not (name.startswith("_") or _STATE_NAME_RE.search(name)):
                continue
            end = self._state_value(text, match.end(), name, line, match.start())
            pos = max(pos, end)

    def _state_value(self, text: str, start: int, name: str, first_line: int,
                     name_at: int) -> int:
        """Record the blob assigned at ``start``; returns where scanning may continue.

        ``first_line`` is the line of the script and ``name_at`` the offset of the
        assignment; the blob's own line is counted only when a record is made,
        because most candidates are not blobs.
        """
        head = text[start:start + 12]
        first = head[:1]
        parsed, value, raw, exact = False, None, "", True
        if first in "{[":
            end = -1
            if len(text) - start <= self._parse_budget:
                try:
                    value, end = _DECODER.raw_decode(text, start)
                    parsed = True
                    self._parse_budget -= end - start
                except (ValueError, RecursionError):
                    self._parse_budget -= len(text) - start
            if not parsed:
                end, exact = self._bracket_end(text, start)
                raw = self._name_scan(text[start:end], False)
        elif head.startswith("JSON.parse"):
            quote = start + 10
            while quote < len(text) and quote < start + 16 and text[quote] in " (\t\n":
                quote += 1
            if text[quote:quote + 1] not in ("'", '"'):
                return start
            end, parsed, value = self._string_blob(text, quote)
            start = quote
        elif first in ("'", '"'):
            end, parsed, value = self._string_blob(text, start)
            if end - start < 40 and not parsed:
                return end  # a short plain string is a setting, not a state blob
        elif first == "(" or head.startswith("function"):
            end, exact = self._bracket_end(text, start)
            raw = self._name_scan(text[start:end], False)
        else:
            return start
        self._assignments += 1
        line = first_line + text.count("\n", 0, name_at)
        island = _island("state-assignment", name, "", max(end - start, 0), parsed, value, raw,
                         line, exact)
        self.islands.append(island)
        if island.framework:
            self._framework(island.framework, "island:" + island.name[:40])
        return end

    def _bracket_end(self, text: str, start: int) -> tuple:
        limit = min(len(text), start + max(self._bracket_budget, 0))
        end, balanced = _js_value_end(text, start, limit)
        self._bracket_budget -= end - start
        if not balanced:
            self.limits.add("state_scan")
        return end, balanced

    def _string_blob(self, text: str, quote: int) -> tuple:
        """``(end, parsed, value)`` for JSON carried inside a JavaScript string literal."""
        close = _js_string_end(text, quote, len(text))
        if close < 0:
            return len(text), False, None
        inner = text[quote + 1:close]
        if len(inner) > min(400_000, self._parse_budget) or inner.lstrip()[:1] not in ("{", "["):
            return close + 1, False, None
        self._parse_budget -= len(inner) * 2
        decoded = None
        if text[quote] == '"':
            ok, decoded = _loads(text[quote:close + 1])
            if not ok or not isinstance(decoded, str):
                decoded = None
        if decoded is None:
            try:
                decoded = _JS_ESCAPE_RE.sub(_js_unescape, inner)
            except ValueError:
                return close + 1, False, None
        parsed, value = _loads(decoded)
        return close + 1, parsed, value

    def _source_maps(self, text: str, where: str, line: int) -> None:
        if "sourceMappingURL" not in text:
            return
        for count, match in enumerate(_SOURCE_MAP_RE.finditer(text)):
            if count >= 3:
                break
            target = match.group(1)
            shown = "inline data: URI" if target[:5].lower() == "data:" else _safe_url(target, 160)
            self._hint("source-map", f"sourceMappingURL={shown}", where,
                       line + text.count("\n", 0, match.start()))

    def _hint(self, kind: str, evidence: str, location: str, line: int) -> None:
        if len(self.hints) >= MAX_DEBUG_HINTS:
            self.limits.add("debug_hints")
            return
        self.hints.append(DebugHint(kind=kind, evidence=clip(evidence, 200), location=location,
                                    line=line))


_HANDLERS = {
    "html": _Collector._h_html, "base": _Collector._h_base, "title": _Collector._h_title,
    "textarea": _Collector._h_textarea, "svg": _Collector._h_svg, "form": _Collector._h_form,
    "meta": _Collector._h_meta, "link": _Collector._h_link, "script": _Collector._h_script,
    "style": _Collector._h_style, "a": _Collector._h_a, "area": _Collector._h_a,
    "img": _Collector._h_img, "source": _Collector._h_source, "video": _Collector._h_media,
    "audio": _Collector._h_media, "track": _Collector._h_track, "iframe": _Collector._h_iframe,
    "frame": _Collector._h_iframe, "object": _Collector._h_object, "embed": _Collector._h_embed,
    "input": _Collector._h_input,
}


def _rel(a: dict) -> tuple:
    tokens = a.get("rel", "")[:300].lower().split()[:20]
    return tuple(dict.fromkeys(clip(token, 40) for token in tokens))[:10]


# --- extraction -----------------------------------------------------------------------

def _prepare(text: str) -> tuple:
    """``(markup, tail, notes)``: constructs the tokeniser handles badly are made inert.

    Everything here is a linear pass. It keeps the standard tokeniser away from
    input it would rescan again and again (or, on older patch levels, reject)
    and makes the result independent of the Python version.
    """
    notes = []
    if _LT in text:
        text = text.replace(_LT, "\ufffd")
    text = text.replace("--!>", "-->").replace("<!--->", "<!---->").replace("<!-->", "<!---->")
    text = _STRAY_LT_RE.sub(_LT, text)
    last_close = text.rfind("-->")
    dangling = text.find("<!--", last_close + 3 if last_close >= 0 else 0)
    if dangling >= 0:
        text = text[:dangling] + text[dangling:].replace("<!--", _LT + "!--")
        notes.append("unterminated-comment")
    last_gt = text.rfind(">")
    return text[:last_gt + 1], text[last_gt + 1:].replace(_LT, "<"), notes


def _debug_hint_for_url(url: str) -> tuple | None:
    low = url[:MAX_URL_CHARS].lower()
    path = low.split("?", 1)[0].split("#", 1)[0]
    if path.endswith(".map"):
        return "source-map", "source map file referenced"
    for marker, kind, label in _DEBUG_URL_MARKERS:
        if marker in low:
            return kind, label
    return None


def _document_url(value: object) -> str:
    """The supplied page URL, cleaned, without fragment; ``""`` unless absolute http(s)."""
    if not isinstance(value, str):
        return ""
    cleaned = _clean_url(value).split("#", 1)[0]
    return cleaned if _origin(cleaned) is not None else ""


def extract_html(html: object, *, base_url: str = "") -> HtmlIntel:
    """Extract passive intelligence from one captured HTML document.

    ``html`` may be ``str`` or ``bytes`` (decoded leniently as UTF-8); ``None`` is
    an empty document and any other object is read through ``str()``.
    ``base_url`` is the URL the document was fetched from; it is only used to
    resolve and label the references found, never requested, and it is ignored
    unless it is an absolute http(s) URL. Input beyond
    ``MAX_HTML_CHARS`` is dropped and every collection is capped (``truncated``,
    ``limits_hit``). Never raises on malformed markup: if the standard tokeniser
    fails, what was collected so far is returned with ``parse_error`` set.
    """
    if html is None:
        html = ""
    over = isinstance(html, (str, bytes, bytearray)) and len(html) > MAX_HTML_CHARS
    text = bound(html, MAX_HTML_CHARS)
    markup, tail, notes = _prepare(text)
    collector = _Collector()
    parse_error = ""
    try:
        collector.feed(markup)
        collector.close()
    except Exception as exc:  # a tokeniser bug must not take the analysis down
        parse_error = type(exc).__name__
    try:
        collector.finish(tail, not parse_error)
    except Exception as exc:
        parse_error = parse_error or type(exc).__name__

    doc_url = _document_url(base_url)
    base_href = _clean_url(collector.base_href or "")
    effective = doc_url
    if base_href:
        candidate = _resolve(doc_url, base_href)
        if _origin(candidate) is not None:
            effective = candidate
    ref = _Ref(doc_url)
    limits = set(collector.limits)

    resources = []
    hints = list(collector.hints)
    for rec in collector.resources:
        # An iframe that only has srcdoc references nothing; its URL stays empty.
        url = _resolve(effective, rec["raw"]) if rec["raw"].strip() else ""
        resources.append(Resource(url=url, **rec))
        if rec["kind"] in ("script", "stylesheet", "preload", "link"):
            hint = _debug_hint_for_url(url)
            if hint and len(hints) < MAX_DEBUG_HINTS:
                hints.append(DebugHint(kind=hint[0], evidence=clip(
                    f"{hint[1]}: {_safe_url(url, 160)}", 200),
                    location=f"{rec['tag']} {rec['attr']}", line=rec["line"]))

    anchors = []
    for href, scheme, rel, target, line in collector.anchors:
        if scheme and scheme not in ("http", "https"):
            url, relation = href, "other"
        elif not href or href.startswith("#"):
            url, relation = _resolve(effective, href), "fragment"
        else:
            url = _resolve(effective, href)
            relation = ref.relation(url)
            if relation == "relative":
                relation = "internal"
        anchors.append(Anchor(href=href, url=url, scheme=scheme, relation=relation, rel=rel,
                              target=target, line=line))

    alternates = tuple(
        Alternate(href=href, url=_resolve(effective, href), hreflang=hreflang, type=kind,
                  media=media, title=title, line=line)
        for href, hreflang, kind, media, title, line in collector.alternates)
    data_attributes = tuple(
        DataAttribute(name=clip(name, 120), category=rec["category"], values=tuple(rec["values"]),
                      count=rec["count"], tags=tuple(rec["tags"]), line=rec["line"])
        for name, rec in collector.data_attrs.items())
    contacts = tuple(
        Contact(kind=kind, source=rec[0], masked=rec[1], domain=rec[2], count=rec[3], line=rec[4])
        for (kind, _key), rec in collector.contacts.items())
    frameworks = tuple(
        FrameworkHint(name=name, markers=tuple(rec["markers"]), count=rec["count"],
                      version=rec["version"])
        for name, rec in sorted(collector.frameworks.items()))
    stats = {
        "input_chars": len(text), "elements": collector.elements,
        "anchors": collector.anchor_total, "resources": collector.resource_total,
        "meta": collector.meta_total, "comments": collector.comment_total,
        "comment_chars": collector.comment_chars, "hidden_inputs": collector.hidden_total,
        "data_attributes": collector.data_attr_total, "inline_scripts": collector.inline_scripts,
        "inline_script_chars": collector.inline_script_chars,
        "inline_styles": collector.inline_styles, "inline_templates": collector.inline_templates,
        "text_chars": collector.text_chars,
        "other_schemes": dict(sorted(collector.other_schemes.items())),
    }
    return HtmlIntel(
        base_url=doc_url, base_href=base_href, effective_base=effective,
        doctype=collector.doctype, title=collector.title or "", lang=collector.lang or "",
        charset=collector.charset, generator=collector.generator or "",
        meta=tuple(collector.meta), csp=tuple(collector.csp),
        referrer_policy=collector.referrer or "", robots=collector.robots or "",
        canonical=_resolve(effective, collector.canonical) if collector.canonical else "",
        alternates=alternates, resources=tuple(resources), anchors=tuple(anchors),
        comments=tuple(collector.comments), hidden_inputs=tuple(collector.hidden),
        data_attributes=data_attributes, json_islands=tuple(collector.islands),
        contacts=contacts, frameworks=frameworks, fields=tuple(collector.fields),
        debug_hints=tuple(hints), stats=stats, truncated=bool(over or limits),
        limits_hit=tuple(sorted(limits)), notes=tuple(notes), parse_error=parse_error)


# --- libraries ------------------------------------------------------------------------

def _library(url: str) -> tuple | None:
    """``(name, version, how)`` read from a script or stylesheet URL, or ``None``."""
    try:
        parts = urlsplit(url[:MAX_URL_CHARS])
    except ValueError:
        return None
    path = unquote(parts.path)[:600]
    for pattern in _LIB_CDN_RES:
        match = pattern.search(path)
        if match:
            return match.group(1).lower(), match.group(2), "cdn-path"
    base = path.rsplit("/", 1)[-1][:200]
    match = _LIB_FILE_RE.fullmatch(base)
    if match:
        return match.group(1).lower(), match.group(2), "file-name"
    stem = _LIB_STEM_RE.fullmatch(base)
    match = _LIB_DIR_RE.search(path)
    if match:
        name = match.group(1).lower()
        if name in _GENERIC_DIRS or len(name) <= 2:
            name = stem.group(1).lower() if stem else ""
        if name:
            return name, match.group(2), "cdn-path"
    match = _LIB_QUERY_RE.search(parts.query[:300])
    if match and stem:
        return stem.group(1).lower(), match.group(1), "query-parameter"
    return None


def _libraries(intel: HtmlIntel) -> list:
    """De-duplicated ``(name, version, host, how, count)`` rows, sorted."""
    rows: dict = {}
    for res in intel.resources:
        if res.kind not in ("script", "stylesheet"):
            continue
        found = _library(res.url)
        if found is None:
            continue
        key = (found[0], found[1], res.host, found[2])
        rows[key] = rows.get(key, 0) + 1
    return [key + (count,) for key, count in sorted(rows.items())]


# --- analysis -------------------------------------------------------------------------

class _Context:
    """Page reference for one analysis run, plus late resolution of relative URLs."""

    def __init__(self, intel: HtmlIntel, url: str) -> None:
        self.page_url = _document_url(url) or intel.base_url
        self.ref = _Ref(self.page_url)
        base = intel.effective_base
        if not base and self.page_url:
            # Extraction had no page URL, so relative references are still relative;
            # a relative <base href> applies on top of the URL supplied now.
            base = self.page_url
            if intel.base_href:
                candidate = _resolve(self.page_url, intel.base_href)
                if _origin(candidate) is not None:
                    base = candidate
        self.base = base
        self.late = bool(base) and base != intel.effective_base

    def abs(self, url: str) -> str:
        if not self.late or not url or _scheme(url):
            return url
        return _resolve(self.base, url)


def _signal(kind: str, title: str, severity: str, confidence: float, evidence: str,
            location: str, detail: dict, references: tuple = ()) -> Signal:
    return Signal(analyzer=ANALYZER, kind=f"{ANALYZER}.{kind}", title=title, severity=severity,
                  confidence=confidence, evidence=evidence, location=location, detail=detail,
                  references=references)


def _examples(urls) -> list:
    return [_safe_url(u, 200) for u in list(urls)[:_MAX_EXAMPLES]]


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _verb(count: int, singular: str, plural: str) -> str:
    return singular if count == 1 else plural


def _sri_algorithms(integrity: str) -> list:
    return [clip(token.split("-", 1)[0].lower(), 20) for token in integrity[:600].split()[:10]]


def _sri_signals(intel: HtmlIntel, ctx: _Context) -> list:
    out = []
    groups: dict = {}
    weak = []
    for res in intel.resources:
        if res.kind not in ("script", "stylesheet"):
            continue
        target = ctx.abs(res.url)
        host = _host_of(target)
        if not host:
            continue
        if res.integrity:
            if not _STRONG_SRI & set(_sri_algorithms(res.integrity)):
                weak.append((res, target))
            continue
        relation = ctx.ref.host_relation(host)
        if relation != "internal":
            groups.setdefault((res.kind, host, relation), []).append((res, target))
    for (kind, host, relation), items in sorted(groups.items())[:_MAX_SIGNALS_PER_KIND * 2]:
        third = relation == "external"
        if kind == "script":
            severity, confidence = ("low", 0.8) if third else ("info", 0.6 if relation == "same-site" else 0.4)
        else:
            severity, confidence = ("low", 0.6) if third else ("info", 0.5 if relation == "same-site" else 0.4)
        word = "script" if kind == "script" else "stylesheet"
        out.append(_signal(
            f"{word}-without-sri",
            f"{_plural(len(items), word)} from {clip(host, 80)} loaded without Subresource Integrity",
            severity, confidence, f"{_party(relation)}: {_safe_url(items[0][1])}",
            f"line {items[0][0].line}",
            {"host": clip(host, 253), "party": _party(relation), "count": len(items),
             "party_basis": "registrable-domain heuristic, no public-suffix list",
             "examples": _examples(t for _r, t in items),
             "crossorigin_missing": sum(1 for r, _t in items if r.crossorigin is None)},
            _REF_SRI))
    if weak:
        algorithms = sorted({a for r, _t in weak for a in _sri_algorithms(r.integrity)})
        out.append(_signal(
            "sri-weak-algorithm",
            f"{_plural(len(weak), 'resource')} {_verb(len(weak), 'carries', 'carry')} an integrity "
            "value without a SHA-2 digest",
            "low", 0.8, f"integrity algorithms: {', '.join(algorithms) or 'none recognised'}; "
            f"{_safe_url(weak[0][1])}", f"line {weak[0][0].line}",
            {"algorithms": algorithms, "count": len(weak),
             "examples": _examples(t for _r, t in weak),
             "note": "browsers ignore digests other than sha256, sha384 and sha512"},
            _REF_SRI))
    return out


def _mixed_content_signals(intel: HtmlIntel, ctx: _Context) -> list:
    if ctx.ref.scheme != "https":
        return []
    active, passive = [], []
    for res in intel.resources:
        target = ctx.abs(res.url)
        if _scheme(target) != "http":
            continue
        if res.kind in _ACTIVE_KINDS or (res.kind == "preload" and res.as_type in _ACTIVE_PRELOAD_AS):
            active.append((res, target))
        elif res.kind in _PASSIVE_KINDS or res.kind == "preload":
            passive.append((res, target))
    out = []
    for items, name, severity, confidence, label in (
            (active, "mixed-content-active", "medium", 0.85, "active"),
            (passive, "mixed-content-passive", "low", 0.8, "passive")):
        if not items:
            continue
        kinds = sorted({r.kind for r, _t in items})
        out.append(_signal(
            name, f"HTTPS page references {_plural(len(items), label + ' resource')} over HTTP",
            severity, confidence, f"{', '.join(kinds)}: {_safe_url(items[0][1])}",
            f"line {items[0][0].line}",
            {"count": len(items), "kinds": kinds, "examples": _examples(t for _r, t in items),
             "note": "browsers block active mixed content and upgrade or block passive content"},
            _REF_MIXED))
    return out


def _base_signals(intel: HtmlIntel, ctx: _Context) -> list:
    if not intel.base_href or ctx.ref.origin is None:
        return []
    target = _origin(_resolve(ctx.page_url, intel.base_href))
    if target is None or target == ctx.ref.origin:
        return []
    relation = ctx.ref.host_relation(target[1])
    third = relation == "external"
    return [_signal(
        "base-href-off-origin", "base href points to another origin",
        "medium" if third else "low", 0.8,
        f"base href {_safe_url(intel.base_href)} on a page from {_safe_url(ctx.page_url, 120)}",
        "base",
        {"base_href": _safe_url(intel.base_href, 300), "party": _party(relation),
         "relative_references": sum(1 for r in intel.resources if not _scheme(r.raw))
         + sum(1 for a in intel.anchors if not a.scheme and a.relation != "fragment")},
        _REF_BASE)]


def _anchor_signals(intel: HtmlIntel, ctx: _Context) -> list:
    hits = []
    for anchor in intel.anchors:
        if not anchor.blank_without_noopener or anchor.relation in ("fragment", "other"):
            continue
        target = ctx.abs(anchor.url)
        if ctx.ref.relation(target) in ("same-site", "external", "unknown"):
            hits.append((anchor, target))
    if not hits:
        return []
    hosts = sorted({_host_of(t) for _a, t in hits})
    where = "to other hosts" if ctx.ref.host else "to absolute URLs (page URL unknown)"
    return [_signal(
        "reverse-tabnabbing-candidate",
        f"{_plural(len(hits), 'link')} {where} {_verb(len(hits), 'opens', 'open')} a new tab "
        "without rel=noopener",
        "info", 0.5, f"target=_blank without noopener: {_safe_url(hits[0][1])}",
        f"line {hits[0][0].line}",
        {"count": len(hits), "hosts": [clip(h, 253) for h in hosts[:20]],
         "examples": _examples(t for _a, t in hits),
         "note": "current browsers imply noopener for target=_blank; older ones do not"},
        _REF_OPENER)]


def _iframe_signals(intel: HtmlIntel, ctx: _Context) -> list:
    groups: dict = {}
    for res in intel.resources:
        if res.kind != "iframe" or res.sandbox is not None:
            continue
        target = ctx.abs(res.url)
        host = _host_of(target)
        if host and ctx.ref.host_relation(host) in ("external", "unknown"):
            groups.setdefault(host, []).append((res, target))
    out = []
    for host, items in sorted(groups.items())[:_MAX_SIGNALS_PER_KIND]:
        relation = ctx.ref.host_relation(host)
        out.append(_signal(
            "iframe-third-party-no-sandbox",
            f"{_plural(len(items), 'iframe')} from {clip(host, 80)} embedded without a sandbox attribute",
            "low" if relation == "external" else "info", 0.6 if relation == "external" else 0.4,
            f"{_party(relation)}: {_safe_url(items[0][1])}", f"line {items[0][0].line}",
            {"host": clip(host, 253), "party": _party(relation), "count": len(items),
             "examples": _examples(t for _r, t in items)},
            _REF_SANDBOX))
    return out


def _comment_signals(intel: HtmlIntel) -> list:
    out = []
    for comment in intel.comments:
        if len(out) >= _MAX_SIGNALS_PER_KIND * 2:
            break
        if "secret" in comment.classes:
            strong = any(k != "long-token" for k in comment.secret_kinds)
            out.append(_signal(
                "comment-secret-shaped",
                f"HTML comment contains secret-shaped text ({', '.join(comment.secret_kinds)})",
                "medium" if strong else "low", 0.5 if strong else 0.3, comment.excerpt,
                f"line {comment.line}",
                {"classes": list(comment.classes), "secret_kinds": list(comment.secret_kinds),
                 "length": comment.length, "line": comment.line},
                _REF_COMMENTS))
        elif "internal" in comment.classes:
            out.append(_signal(
                "comment-internal-reference",
                f"HTML comment names an internal-looking host ({', '.join(comment.hosts[:3])})",
                "low", 0.5, comment.excerpt, f"line {comment.line}",
                {"classes": list(comment.classes), "hosts": list(comment.hosts),
                 "length": comment.length, "line": comment.line},
                _REF_COMMENTS))
    return out


def _island_signals(intel: HtmlIntel) -> list:
    out = []
    for island in intel.json_islands:
        if not island.sensitive or len(out) >= _MAX_SIGNALS_PER_KIND:
            continue
        label = f"{island.kind} {island.name}" if island.name else f"unnamed {island.kind}"
        paths = [p for p, _r in island.sensitive]
        named = any(r.startswith(("credential", "jwt", "known")) for _p, r in island.sensitive)
        out.append(_signal(
            "state-sensitive-keys",
            f"State blob ({label}) has {_plural(len(paths), 'key')} that "
            f"{_verb(len(paths), 'looks', 'look')} sensitive",
            "low", 0.45 if island.parsed and named else 0.35,
            f"{label} ({island.size} chars): {', '.join(paths[:6])}",
            f"line {island.line}",
            {"kind": island.kind, "name": island.name, "framework": island.framework,
             "size": island.size, "parsed": island.parsed,
             "keys": [{"path": p, "reason": r} for p, r in island.sensitive],
             "note": "key names only; values are not kept"},
            _REF_COMMENTS))
    return out


def _hint_host_signals(intel: HtmlIntel, ctx: _Context) -> list:
    hosts: dict = {}
    for res in intel.resources:
        if res.kind in ("dns-prefetch", "preconnect"):
            host = _host_of(ctx.abs(res.url))
            if host:
                hosts.setdefault(host, set()).add(res.kind)
    if not hosts:
        return []
    names = sorted(hosts)
    return [_signal(
        "connection-hint-hosts",
        f"{_plural(len(names), 'host')} named in dns-prefetch or preconnect hints",
        "info", 0.9, ", ".join(clip(h, 80) for h in names[:8]), "link rel",
        {"hosts": [{"host": clip(h, 253), "hints": sorted(hosts[h]),
                    "party": _party(ctx.ref.host_relation(h))} for h in names[:60]],
         "count": len(names)},
        _REF_HINTS)]


def _nonprod_signals(intel: HtmlIntel, ctx: _Context) -> list:
    found: dict = {}

    def note(url: str, source: str) -> None:
        host = _host_of(url)
        if not host or host == ctx.ref.host:
            return
        rec = found.get(host)
        if rec is None:
            category = _host_category(host)
            rec = found[host] = {"category": category, "sources": set(), "urls": [], "count": 0}
        if rec["category"]:
            rec["count"] += 1
            rec["sources"].add(source)
            if len(rec["urls"]) < 3:
                rec["urls"].append(url)

    for res in intel.resources:
        note(ctx.abs(res.url), res.kind)
    for anchor in intel.anchors:
        if anchor.relation not in ("fragment", "other"):
            note(ctx.abs(anchor.url), "anchor")
    for alt in intel.alternates:
        note(ctx.abs(alt.url), "alternate")
    if intel.canonical:
        note(ctx.abs(intel.canonical), "canonical")
    if intel.base_href:
        note(_resolve(ctx.page_url, intel.base_href), "base")
    out = []
    flagged = sorted((h, r) for h, r in found.items() if r["category"])
    for host, rec in flagged[:_MAX_SIGNALS_PER_KIND]:
        firm = rec["category"] != "non-production-name"
        out.append(_signal(
            "non-production-host",
            f"Page references a non-production-looking host: {clip(host, 80)} ({rec['category']})",
            "low", 0.6 if firm else 0.4,
            f"{', '.join(sorted(rec['sources']))}: {_safe_url(rec['urls'][0])}", clip(host, 120),
            {"host": clip(host, 253), "category": rec["category"], "count": rec["count"],
             "sources": sorted(rec["sources"]), "examples": _examples(rec["urls"])},
            _REF_COMMENTS))
    return out


def _debug_signals(intel: HtmlIntel) -> list:
    maps = [h for h in intel.debug_hints if h.kind == "source-map"]
    others = [h for h in intel.debug_hints if h.kind != "source-map"]
    out = []
    if maps:
        out.append(_signal(
            "source-map-hint", f"{_plural(len(maps), 'source map reference')} observed",
            "info", 0.7, maps[0].evidence, f"{maps[0].location} line {maps[0].line}",
            {"count": len(maps), "hints": [h.to_dict() for h in maps[:10]]}, _REF_COMMENTS))
    if others:
        kinds = sorted({h.kind for h in others})
        out.append(_signal(
            "debug-build-hint",
            f"Development or debug build markers observed ({', '.join(kinds)})",
            "low", 0.5, others[0].evidence, f"{others[0].location} line {others[0].line}",
            {"count": len(others), "kinds": kinds, "hints": [h.to_dict() for h in others[:10]]},
            _REF_COMMENTS))
    return out


def _field_signals(intel: HtmlIntel, ctx: _Context) -> list:
    out = []
    passwords = [f for f in intel.fields if f.type == "password"]
    if passwords and ctx.ref.scheme == "http":
        names = [f.name or "<unnamed>" for f in passwords[:20]]
        out.append(_signal(
            "password-on-http-page", "Password input is present on a page loaded over HTTP",
            "medium", 0.9, f"{_safe_url(ctx.page_url)} password inputs: {', '.join(names)}",
            f"line {passwords[0].line}", {"fields": names, "count": len(passwords)},
            _REF_TRANSPORT))
    open_fields = [f for f in intel.fields
                   if f.autocomplete_effective in ("", "on") and f.type != "hidden"]
    if open_fields:
        out.append(_signal(
            "autocomplete-sensitive-field",
            f"{_plural(len(open_fields), 'sensitive field')} "
            f"{_verb(len(open_fields), 'does', 'do')} not disable or scope autocomplete",
            "info", 0.5,
            ", ".join(f"{f.name or '<unnamed>'} ({f.category})" for f in open_fields[:6]),
            f"line {open_fields[0].line}",
            {"count": len(open_fields),
             "fields": [{"name": f.name, "type": f.type, "category": f.category,
                         "autocomplete": f.autocomplete} for f in open_fields[:30]],
             "note": "browsers may ignore autocomplete=off on login fields"},
            _REF_AUTOCOMPLETE))
    return out


def _library_signals(intel: HtmlIntel) -> list:
    rows = _libraries(intel)
    if not rows:
        return []
    listing = [f"{name} {version}" for name, version, _h, _how, _c in rows]
    return [_signal(
        "library-versions",
        f"{_plural(len(rows), 'library version')} readable from script and stylesheet URLs",
        "info", 0.7, ", ".join(dict.fromkeys(listing))[:280], "script src",
        {"libraries": [{"name": clip(name, 80), "version": version, "host": clip(host, 253),
                        "source": how, "count": count}
                       for name, version, host, how, count in rows[:60]],
         "count": len(rows),
         "note": "inventory only; no statement about known issues in these versions"})]


def analyze_html(intel: HtmlIntel, *, url: str = "") -> list[Signal]:
    """Review signals for one extracted page, highest priority first.

    ``url`` is the page URL; it defaults to the ``base_url`` given to
    ``extract_html``. Checks that compare against the page (party labels, mixed
    content, off-origin ``base``, HTTP password pages) need it; without it party
    is reported as unknown and those checks stay silent. Raises ``TypeError``
    when ``intel`` is not an :class:`HtmlIntel`.
    """
    if not isinstance(intel, HtmlIntel):
        raise TypeError("analyze_html expects the HtmlIntel returned by extract_html")
    ctx = _Context(intel, url if isinstance(url, str) else "")
    out: list = []
    out.extend(_sri_signals(intel, ctx))
    out.extend(_mixed_content_signals(intel, ctx))
    out.extend(_base_signals(intel, ctx))
    out.extend(_anchor_signals(intel, ctx))
    out.extend(_iframe_signals(intel, ctx))
    out.extend(_comment_signals(intel))
    out.extend(_island_signals(intel))
    out.extend(_hint_host_signals(intel, ctx))
    out.extend(_nonprod_signals(intel, ctx))
    out.extend(_debug_signals(intel))
    out.extend(_field_signals(intel, ctx))
    out.extend(_library_signals(intel))
    return sort_signals(out)


# --- inventory and summary ------------------------------------------------------------

def link_inventory(intel: HtmlIntel, *, scope: Scope | None = None) -> dict:
    """Split every URL the page references into in-scope, out-of-scope and third-party.

    With a ``scope`` the decision is ``scope.allows_url``; what it refuses is
    "out of scope" when the host shares the registrable domain of the page or of
    one of the scope's include or exclude rules, and "third party" otherwise.
    Without a scope only the page's own host counts as in scope, sibling hosts
    are out of scope and the rest is third party. URLs that cannot be placed
    (relative without a base, or no page and no scope) are ``unclassified``.
    Lists are de-duplicated, sorted and masked like every other output; anchors
    with non-web schemes are only counted. Raises ``TypeError`` for a wrong
    ``intel`` or a ``scope`` without ``allows_url``.
    """
    if not isinstance(intel, HtmlIntel):
        raise TypeError("link_inventory expects the HtmlIntel returned by extract_html")
    allows = getattr(scope, "allows_url", None)
    if scope is not None and not callable(allows):
        raise TypeError("scope must provide allows_url(url)")
    ref = _Ref(intel.base_url)
    own_sites = {ref.site} if ref.site else set()
    if scope is not None:
        # An excluded or wrong-port host of the target is out of scope, not third party.
        for attr in ("include", "exclude"):
            for rule in list(getattr(scope, attr, ()) or ())[:200]:
                site = _registrable(str(rule)[:300].lstrip("*."))
                if site:
                    own_sites.add(site)

    urls: dict = {}
    for res in intel.resources:
        urls.setdefault(res.url, None)
    for anchor in intel.anchors:
        if anchor.relation not in ("fragment", "other"):
            urls.setdefault(anchor.url, None)
    for alt in intel.alternates:
        urls.setdefault(alt.url, None)
    if intel.canonical:
        urls.setdefault(intel.canonical, None)

    buckets: dict = {"in_scope": set(), "out_of_scope": set(), "third_party": set(),
                     "unclassified": set()}
    hosts: dict = {name: set() for name in buckets}
    for url in urls:
        if not url or _scheme(url) not in ("", "http", "https"):
            continue
        host = _host_of(url)
        if not host or url.startswith("//"):
            bucket = "unclassified"
        else:
            try:
                url = canonical_url(url)
            except (ValueError, UnicodeError):
                url = url.split("#", 1)[0]
            if scope is not None:
                if allows(url):
                    bucket = "in_scope"
                else:
                    bucket = "out_of_scope" if _registrable(host) in own_sites else "third_party"
            elif not ref.host:
                bucket = "unclassified"
            else:
                relation = ref.host_relation(host)
                bucket = {"internal": "in_scope", "same-site": "out_of_scope"}.get(
                    relation, "third_party")
        buckets[bucket].add(_safe_url(url, MAX_URL_CHARS))
        if host:
            hosts[bucket].add(clip(host, 253))

    result: dict = {
        "basis": "scope" if scope is not None else ("page-host" if ref.host else "none"),
        "party_basis": "registrable-domain heuristic, no public-suffix list",
        "page_url": _safe_url(intel.base_url, MAX_URL_CHARS),
    }
    truncated = False
    for name, values in buckets.items():
        ordered = sorted(values)
        truncated = truncated or len(ordered) > MAX_INVENTORY_URLS
        result[name] = ordered[:MAX_INVENTORY_URLS]
    result["hosts"] = {name: sorted(values)[:500] for name, values in hosts.items()}
    result["counts"] = {name: len(values) for name, values in buckets.items()}
    result["other_schemes"] = dict(intel.stats.get("other_schemes", {}))
    result["truncated"] = truncated or intel.truncated
    return result


def _count_by(items, key) -> dict:
    counts: dict = {}
    for item in items:
        for name in key(item):
            counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items()))


def summarize_html(intel: HtmlIntel) -> dict:
    """Counts and headline facts of one extracted page, for listings and dashboards."""
    if not isinstance(intel, HtmlIntel):
        raise TypeError("summarize_html expects the HtmlIntel returned by extract_html")
    ref = _Ref(intel.base_url)
    resource_hosts = sorted({r.host for r in intel.resources if r.host})
    third_party = [h for h in resource_hosts if ref.host_relation(h) == "external"]
    emails = [c for c in intel.contacts if c.kind == "email"]
    return {
        "base_url": _safe_url(intel.base_url, MAX_URL_CHARS),
        "title": intel.title, "lang": intel.lang, "charset": intel.charset,
        "doctype": intel.doctype, "generator": intel.generator,
        "base_href": _safe_url(intel.base_href, MAX_URL_CHARS),
        "canonical": _safe_url(intel.canonical, MAX_URL_CHARS),
        "meta": {
            "total": intel.stats.get("meta", len(intel.meta)),
            "by_category": _count_by(intel.meta, lambda m: (m.category,)),
            "csp_policies": len(intel.csp), "referrer_policy": intel.referrer_policy,
            "robots": intel.robots,
        },
        "alternates": len(intel.alternates),
        "resources": {
            "total": intel.stats.get("resources", len(intel.resources)),
            "by_kind": _count_by(intel.resources, lambda r: (r.kind,)),
            "with_integrity": sum(1 for r in intel.resources if r.integrity),
            "hosts": [clip(h, 253) for h in resource_hosts[:100]],
            "third_party_hosts": [clip(h, 253) for h in third_party[:100]],
            "party_basis": "registrable-domain heuristic, no public-suffix list",
        },
        "anchors": {
            "total": intel.stats.get("anchors", len(intel.anchors)),
            "by_relation": _count_by(intel.anchors, lambda a: (a.relation,)),
            "blank_without_noopener": sum(1 for a in intel.anchors if a.blank_without_noopener),
            "other_schemes": dict(intel.stats.get("other_schemes", {})),
        },
        "comments": {
            "total": intel.stats.get("comments", len(intel.comments)),
            "kept": len(intel.comments),
            "by_class": _count_by(intel.comments, lambda c: c.classes),
        },
        "hidden_inputs": {
            "total": intel.stats.get("hidden_inputs", len(intel.hidden_inputs)),
            "by_category": _count_by(intel.hidden_inputs, lambda h: (h.category,)),
        },
        "data_attributes": {
            "total": intel.stats.get("data_attributes", 0),
            "interesting_names": len(intel.data_attributes),
            "by_category": _count_by(intel.data_attributes, lambda d: (d.category,)),
        },
        "json_islands": {
            "total": len(intel.json_islands),
            "parsed": sum(1 for i in intel.json_islands if i.parsed),
            "chars": sum(i.size for i in intel.json_islands),
            "by_kind": _count_by(intel.json_islands, lambda i: (i.kind,)),
            "names": [i.name for i in intel.json_islands if i.name][:30],
            "with_sensitive_keys": sum(1 for i in intel.json_islands if i.sensitive),
        },
        "contacts": {
            "emails": len(emails),
            "phones": sum(1 for c in intel.contacts if c.kind == "phone"),
            "email_domains": sorted({c.domain for c in emails if c.domain})[:50],
        },
        "frameworks": [f.name for f in intel.frameworks],
        "libraries": [f"{name} {version}" for name, version, _h, _how, _c in _libraries(intel)][:60],
        "sensitive_fields": _count_by(intel.fields, lambda f: (f.category,)),
        "debug_hints": _count_by(intel.debug_hints, lambda h: (h.kind,)),
        "truncated": intel.truncated, "limits_hit": list(intel.limits_hit),
        "notes": list(intel.notes), "parse_error": intel.parse_error,
    }
