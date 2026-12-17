"""Offline inventory and review of dependency manifests.

Purpose
-------
Turn the *text* of a dependency manifest or lock file that a researcher already
holds (from a program's in-scope source code, or a file exposed on an in-scope
web server) into

* a structured list of :class:`Dependency` records (:func:`parse_manifest`),
* review signals about what the file itself says (:func:`analyze_manifest`),
* an inventory summary (:func:`inventory`), and
* a minimal CycloneDX 1.5 SBOM (:func:`to_cyclonedx`) that can be handed to an
  external scanner the researcher chooses.

Supported files: npm ``package.json``, ``package-lock.json`` (v1/v2/v3),
``yarn.lock`` (v1; Berry best effort), ``pnpm-lock.yaml`` (best effort) and
``.npmrc``; Python ``requirements.txt``, ``Pipfile.lock``, ``pyproject.toml``,
``poetry.lock``; ``go.mod``; Maven ``pom.xml``; Gradle ``build.gradle`` (best
effort); ``Gemfile.lock``; ``composer.json`` / ``composer.lock``;
``Cargo.toml`` / ``Cargo.lock``; .NET ``packages.config`` and ``*.csproj``.

Limits
------
* **Offline and pure.** No registry lookup, no network, no vulnerability
  database, no filesystem access, no subprocess. Paths and URLs found in a file
  (``-r other.txt``, ``file:../lib``, registry URLs) are recorded as text and
  never opened or contacted.
* **The module reports what the file says.** It does not know whether a package
  name exists on a public registry, which version would really be installed, or
  whether a version has known issues. Feed the SBOM to a scanner for that.
* **Signals are review priorities, not verdicts.** In particular the
  "dependency-confusion review candidate" signal lists names that *look*
  private next to an extra package index. It needs the program owner's
  confirmation, and nothing may be published or registered to test it unless
  the program's rules explicitly allow that.
* **Hostile input.** Size, line count, line length, nesting and element counts
  are bounded before any pattern runs. XML with a ``DOCTYPE`` or ``ENTITY``
  declaration is rejected (also when it only appears in a comment). Input that
  cannot be read raises :class:`ManifestError`; malformed lines in line based
  formats are skipped and counted in ``Manifest.notes``.
* **Best effort formats.** ``pnpm-lock.yaml`` and Berry ``yarn.lock`` are read
  with a small indentation based reader (no YAML library, no anchors, no
  multi-line scalars). ``build.gradle`` is matched line by line: version
  catalogs, the ``plugins {}`` block and computed coordinates are not resolved.
  Maven and MSBuild property substitution only knows properties defined in the
  same file; parent POMs, BOM imports and ``settings.xml`` mirrors are unknown.
* **Line numbers are best effort** for JSON and TOML files (first line that
  starts with the key; ``0`` when there is none, as in minified JSON).
* **Secrets are redacted while parsing.** Passwords and tokens inside URLs
  (user info, secret-named query or fragment parameters), npm auth settings,
  ``Authorization`` headers and secret-named assignments or options in
  install-script commands are masked before they reach any result object. A
  short URL user name without a password is kept as written. Other secret
  shapes are the job of the ``secrets`` analyzer.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Optional
from urllib.parse import quote
from xml.parsers import expat

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "ECOSYSTEMS",
    "KINDS",
    "SCOPES",
    "MAX_MANIFEST_CHARS",
    "CONFUSION_CAUTION",
    "ManifestError",
    "Dependency",
    "Registry",
    "Script",
    "EmbeddedSecret",
    "Directive",
    "Manifest",
    "detect_manifest",
    "parse_manifest",
    "classify_version_spec",
    "analyze_manifest",
    "inventory",
    "package_url",
    "to_cyclonedx",
]

ANALYZER = "dependency_manifest"

# kind -> (ecosystem, is_lock). The kind id is the canonical file name.
_KIND_INFO = {
    "package.json": ("npm", False),
    "package-lock.json": ("npm", True),
    "yarn.lock": ("npm", True),
    "pnpm-lock.yaml": ("npm", True),
    ".npmrc": ("npm", False),
    "requirements.txt": ("pypi", False),
    "Pipfile.lock": ("pypi", True),
    "pyproject.toml": ("pypi", False),
    "poetry.lock": ("pypi", True),
    "go.mod": ("golang", False),
    "pom.xml": ("maven", False),
    "build.gradle": ("maven", False),
    "Gemfile.lock": ("gem", True),
    "composer.json": ("composer", False),
    "composer.lock": ("composer", True),
    "Cargo.toml": ("cargo", False),
    "Cargo.lock": ("cargo", True),
    "packages.config": ("nuget", False),
    "csproj": ("nuget", False),
}
KINDS = tuple(_KIND_INFO)
ECOSYSTEMS = ("npm", "pypi", "golang", "maven", "gem", "composer", "cargo", "nuget")
SCOPES = ("runtime", "dev", "optional", "peer")

# Hard ceilings. Real manifests of very large projects stay far below these.
MAX_MANIFEST_CHARS = MAX_INPUT_CHARS
MAX_LINES = 200_000
MAX_LINE_CHARS = 4_096
MAX_DEPENDENCIES = 50_000
MAX_NAME_CHARS = 256
MAX_SPEC_CHARS = 512
MAX_URL_CHARS = 1_024
MAX_SCRUB_CHARS = 8_192
MAX_DEPTH = 64
MAX_XML_NODES = 200_000
MAX_XML_ATTRS = 64
MAX_PROPERTIES = 2_000     # Maven / MSBuild properties kept per file
MAX_REGISTRIES = 500
MAX_SECRETS = 100
MAX_SCRIPTS = 200
MAX_DIRECTIVES = 2_000
MAX_NOTES = 50
MAX_ITEMS = 200            # per-list ceiling inside signal details
MAX_MANIFESTS = 2_000
SNIFF_CHARS = 65_536

_REF_CICD = "https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse"
_REF_PIP_INDEX = "https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-extra-index-url"
_REF_PIP_SECURE = "https://pip.pypa.io/en/stable/topics/secure-installs/"
_REF_NPM_SCOPE = "https://docs.npmjs.com/cli/v10/using-npm/scope"
_REF_NPM_LOCK = "https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json"
_REF_NPM_SCRIPTS = "https://docs.npmjs.com/cli/v10/using-npm/scripts"
_REF_NPMRC = "https://docs.npmjs.com/cli/v10/configuring-npm/npmrc"
_REF_MAVEN_REPOS = "https://maven.apache.org/guides/mini/guide-multiple-repositories.html"

CONFUSION_CAUTION = (
    "Review candidate only. This check is offline: it has not looked up whether any of these "
    "names exist on a public registry. Ask the program owner how these packages are resolved. "
    "Do not publish, register or claim any package name to test this unless the program's "
    "rules explicitly allow it."
)

# Hosts of the default public registries (and the code hosts they download from).
_PUBLIC_HOSTS = frozenset({
    "registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com",
    "pypi.org", "files.pythonhosted.org", "pypi.python.org", "upload.pypi.org",
    "repo.maven.apache.org", "repo1.maven.org", "central.sonatype.com", "oss.sonatype.org",
    "s01.oss.sonatype.org", "plugins.gradle.org", "maven.google.com", "dl.google.com",
    "jitpack.io", "repo.spring.io", "jcenter.bintray.com",
    "rubygems.org", "index.rubygems.org",
    "packagist.org", "repo.packagist.org", "api.github.com", "codeload.github.com",
    "github.com", "gitlab.com", "bitbucket.org",
    "crates.io", "index.crates.io", "static.crates.io",
    "api.nuget.org", "www.nuget.org", "nuget.org",
    "proxy.golang.org", "sum.golang.org",
})

# Hosts that were retired or renamed; a reference to one deserves a look.
_DEPRECATED_HOSTS = {
    "jcenter.bintray.com": "JCenter (Bintray) was deprecated in 2021",
    "gems.github.com": "the GitHub gem host was discontinued",
    "gemcutter.org": "Gemcutter was renamed to rubygems.org",
    "pypi.python.org": "legacy PyPI host name, replaced by pypi.org",
    "registry.npm.taobao.org": "the Taobao npm mirror moved to npmmirror.com",
    "npm.taobao.org": "the Taobao npm mirror moved to npmmirror.com",
    "registry.nodejitsu.com": "the Nodejitsu npm mirror was retired",
    "download.java.net": "the java.net Maven repositories were retired",
    "gitorious.org": "Gitorious was closed in 2015",
    "bower.herokuapp.com": "legacy Bower registry host",
}
_DEPRECATED_SUFFIXES = (
    ("bintray.com", "Bintray was shut down in 2021"),
    ("codehaus.org", "Codehaus shut down in 2015"),
    ("rubyforge.org", "RubyForge shut down in 2014"),
    ("googlecode.com", "Google Code was closed in 2016"),
)

_INTERNAL_TLDS = ("internal", "corp", "local", "lan", "intranet", "intra", "localdomain",
                  "home", "private")

# npm scopes that are well known to be public. A scope outside this list is not
# proof of anything; it only makes a name worth a second look.
_PUBLIC_NPM_SCOPES = frozenset({
    "types", "babel", "angular", "angular-devkit", "angular-eslint", "schematics", "ngtools",
    "ngrx", "vue", "vitejs", "vitest", "nuxt", "nuxtjs", "sveltejs", "nestjs", "aws-sdk",
    "aws-crypto", "aws-cdk", "aws-amplify", "smithy", "google-cloud", "googleapis", "firebase",
    "grpc", "azure", "microsoft", "fluentui", "rushstack", "mui", "material-ui", "emotion",
    "reduxjs", "testing-library", "typescript-eslint", "eslint", "eslint-community", "jest",
    "rollup", "webpack-cli", "webassemblyjs", "xtuc", "storybook", "sentry", "sentry-internal",
    "octokit", "actions", "apollo", "graphql-tools", "graphql-codegen", "fortawesome",
    "popperjs", "floating-ui", "swc", "esbuild", "next", "tanstack", "radix-ui", "headlessui",
    "heroicons", "tailwindcss", "stripe", "opentelemetry", "sinclair", "sindresorhus",
    "jridgewell", "humanwhocodes", "nodelib", "isaacs", "npmcli", "pkgjs", "tootallnate",
    "xmldom", "protobufjs", "bcoe", "istanbuljs", "cspotcode", "tsconfig", "colors",
    "discoveryjs", "ampproject", "hapi", "sideway", "sinonjs", "ungap", "ionic", "capacitor",
    "expo", "react-native", "react-native-community", "react-navigation", "react-aria",
    "react-stately", "react-types", "reach", "chakra-ui", "ant-design", "nrwl", "nx", "lerna",
    "changesets", "commitlint", "semantic-release", "prisma", "trpc", "supabase", "vercel",
    "cloudflare", "remix-run", "shopify", "slack", "twilio", "sendgrid", "elastic", "algolia",
    "hotwired", "rails", "playwright", "puppeteer", "wdio", "cypress", "parcel", "lezer",
    "codemirror", "tiptap", "lit", "lit-labs", "polymer", "webcomponents", "stencil",
    "ethersproject", "openzeppelin", "solana", "metamask", "walletconnect", "noble", "scure",
    "chainlink", "uniswap", "nomiclabs", "nomicfoundation", "typechain", "cosmjs", "alloc",
    "esbuild-kit", "napi-rs", "rtsao", "mapbox", "turf", "dnd-kit", "formatjs", "internationalized",
    "hookform", "datadog", "newrelic", "launchdarkly", "auth0", "okta", "clerk", "mdx-js",
    "docusaurus", "astrojs", "csstools", "pmmmwh", "svgr", "tsd", "yarnpkg", "pnpm", "bufbuild",
    "connectrpc", "langchain", "anthropic-ai", "huggingface", "zeit", "leichtgewicht",
    "gar", "kwsites", "one-ini", "eslint-types", "ctrl", "pkgr", "tybys", "emnapi", "oxc-project",
    "biomejs", "bundled-es-modules", "inquirer", "mswjs", "open-draft", "polka", "kurkle",
})
_INTERNAL_NAME_TOKENS = frozenset({
    "internal", "private", "corp", "intranet", "inhouse", "proprietary", "confidential",
})

_NPM_SECTIONS = (
    ("dependencies", "runtime"),
    ("devDependencies", "dev"),
    ("optionalDependencies", "optional"),
    ("peerDependencies", "peer"),
)
_NPM_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
_COMPOSER_INSTALL_SCRIPTS = (
    "pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd",
    "post-autoload-dump", "post-root-package-install", "post-create-project-cmd",
    "pre-autoload-dump",
)
_COMPOSER_PLATFORM = re.compile(r"^(?:php(?:-[a-z0-9-]{1,30})?|hhvm|ext-[a-z0-9_.\-]{1,60}"
                                r"|lib-[a-z0-9_.\-]{1,60}|composer(?:-[a-z-]{1,30})?)$")


class ManifestError(Exception):
    """Raised when input cannot be read as the requested manifest.

    ``code`` is a stable machine id: ``type``, ``too-large``, ``unknown-kind``,
    ``malformed``, ``doctype``, ``limit`` or ``unexpected-root``.
    """

    def __init__(self, message: str, code: str = "malformed") -> None:
        super().__init__(message)
        self.code = code


# --- result types -----------------------------------------------------------

@dataclass(frozen=True)
class Dependency:
    """One dependency entry as written in a manifest or lock file."""

    name: str                      # maven: "groupId:artifactId"
    version_spec: str = ""         # the range or pin as written
    resolved_version: str = ""     # exact version when the file states one
    ecosystem: str = ""            # purl type: npm, pypi, golang, maven, gem, composer, cargo, nuget
    scope: str = "runtime"         # runtime | dev | optional | peer
    source: Optional[str] = None   # registry URL, git URL, path, or None (default registry)
    integrity: str = ""            # hash or checksum as written (first one when several)
    line: int = 0                  # 1-based, 0 when unknown
    direct: Optional[bool] = None  # None when the format does not say
    marker: str = ""               # environment marker (PEP 508), when present

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version_spec": self.version_spec,
            "resolved_version": self.resolved_version,
            "ecosystem": self.ecosystem,
            "scope": self.scope,
            "source": self.source,
            "integrity": self.integrity,
            "line": self.line,
            "direct": self.direct,
            "marker": self.marker,
        }


@dataclass(frozen=True)
class Registry:
    """A package index, registry or repository named in the file (URL is redacted)."""

    url: str
    kind: str          # index | extra-index | find-links | scope-registry | repository | ...
    name: str = ""     # scope, repository id or source name
    line: int = 0
    scheme: str = ""
    host: str = ""

    def to_dict(self) -> dict:
        return {"url": self.url, "kind": self.kind, "name": self.name, "line": self.line,
                "scheme": self.scheme, "host": self.host}


@dataclass(frozen=True)
class Script:
    """An install-time script declared by the manifest (command text is redacted)."""

    name: str
    command: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"name": self.name, "command": self.command, "line": self.line}


@dataclass(frozen=True)
class EmbeddedSecret:
    """A credential found in the file. Only the redacted form is kept."""

    kind: str          # url-password | url-token | url-query-token | auth-token | authorization-header | env-reference | config-credential
    redacted: str
    line: int = 0

    def to_dict(self) -> dict:
        return {"kind": self.kind, "redacted": self.redacted, "line": self.line}


@dataclass(frozen=True)
class Directive:
    """A non-dependency instruction: replace, exclude, retract, patch, include, constraint."""

    kind: str
    subject: str
    target: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"kind": self.kind, "subject": self.subject, "target": self.target,
                "line": self.line}


@dataclass(frozen=True)
class Manifest:
    """Everything read from one manifest or lock file."""

    kind: str
    ecosystem: str
    filename: str = ""
    is_lock: bool = False
    name: str = ""                 # project name, when the file states one
    version: str = ""
    format_version: str = ""       # lockfileVersion, lock-version, "go" directive, ...
    dependencies: tuple = ()
    registries: tuple = ()
    scripts: tuple = ()
    install_script_packages: tuple = ()   # lock entries flagged as having install scripts
    secrets: tuple = ()
    directives: tuple = ()
    declared: tuple = ()           # names a lock file says were requested (runtime and dev)
    default_registry: Optional[bool] = None   # is the public default index still consulted
    flags: tuple = ()              # e.g. "trusted-host:pypi.example", "strict-ssl-disabled"
    integrity_checked: int = 0     # lock entries for which the format expects a hash
    integrity_missing: tuple = ()  # "name@version" of those without one
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "ecosystem": self.ecosystem,
            "filename": self.filename,
            "is_lock": self.is_lock,
            "name": self.name,
            "version": self.version,
            "format_version": self.format_version,
            "dependencies": [d.to_dict() for d in self.dependencies],
            "registries": [r.to_dict() for r in self.registries],
            "scripts": [s.to_dict() for s in self.scripts],
            "install_script_packages": list(self.install_script_packages),
            "secrets": [s.to_dict() for s in self.secrets],
            "directives": [d.to_dict() for d in self.directives],
            "declared": list(self.declared),
            "default_registry": self.default_registry,
            "flags": list(self.flags),
            "integrity_checked": self.integrity_checked,
            "integrity_missing": list(self.integrity_missing),
            "notes": list(self.notes),
        }


# --- redaction --------------------------------------------------------------

_ENV_REF = re.compile(r"^(?:\$\{[A-Za-z_][A-Za-z0-9_.:\-]{0,100}\}|\$[A-Za-z_][A-Za-z0-9_]{0,100}"
                      r"|%[A-Za-z_][A-Za-z0-9_]{0,100}%|\$\([A-Za-z_][A-Za-z0-9_.]{0,100}\))$")
# The user-info and dangling-authority bounds cover a whole scrubbed value
# (MAX_SCRUB_CHARS): long tokens such as JWTs are used as URL passwords.
_USERINFO_RE = re.compile(r"(?<![A-Za-z0-9+.\-])([A-Za-z][A-Za-z0-9+.\-]{0,30}://)"
                          r"([^\s/?#\"'<>]{1,8192})@")
_QUERY_PARAM_RE = re.compile(r"([?&;#]([A-Za-z0-9_.\-]{1,60})=)([^&#\s\"'<>]{1,2048})")
_SECRET_PARAM_NAMES = frozenset({"sig", "key", "auth", "pwd", "pass"})
_SECRET_PARAM_WORDS = ("token", "secret", "password", "passwd", "signature", "credential",
                       "apikey", "api_key", "api-key", "jwt")
_AUTH_ASSIGN_RE = re.compile(
    r"((?<![A-Za-z0-9])(?:_authToken|_auth|_password|npmAuthToken|npmAuthIdent)"
    r"[\"']?\s{0,4}[=:]\s{0,4}[\"']?)([^\s\"']{1,2048})")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\s{0,4}[:=]\s{0,4}[\"']?(?:bearer|basic|token)\s{1,4})([^\s\"']{1,2048})")
_DANGLING_RE = re.compile(r"(://)[^\s/?#]{1,8192}$")
# Install-script commands are free shell text: secret-named assignments
# (TOKEN=..., "X-Api-Key: ..."), options (--password ...) and "-u user:pass".
_CMD_SECRET_WORD = (r"(?:password|passwd|passphrase|pwd|secret|token|api[_\-]?key|access[_\-]?key"
                    r"|private[_\-]?key|auth[_\-]?key|credentials?|authorization)")
_CMD_ASSIGN_RE = re.compile(
    r"(?i)(" + _CMD_SECRET_WORD + r"[A-Za-z0-9_\-]{0,20}[\"']?\s{0,4}[=:]\s{0,4}[\"']?)"
    r"([^\s\"'&|;]{1,2048})")
_CMD_OPTION_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9])-{1,2}[A-Za-z0-9_\-]{0,30}?" + _CMD_SECRET_WORD
    + r"[A-Za-z0-9_\-]{0,20}\s{1,4}[\"']?)([^\s\"'&|;]{1,2048})")
_CMD_USER_RE = re.compile(r"((?<![A-Za-z0-9\-])(?:-u|--user)\s{1,4}[\"']?[^\s:\"']{1,100}:)"
                          r"([^\s\"']{1,2048})")
_AUTH_SCHEMES = frozenset({"bearer", "basic", "token", "digest", "negotiate"})
_BENIGN_USERS = frozenset({"git", "hg", "svn", "anonymous", "anon", "user", "oauth2", "x-access-token",
                           "x-token-auth", "token", "__token__"})


def _token_like(user: str) -> bool:
    """A password-less user-info part that reads as a token rather than a user name."""
    if user.lower() in _BENIGN_USERS or len(user) < 8:
        return False
    if len(user) >= 20:
        return True
    return any(c.isdigit() for c in user) and any(c.isalpha() for c in user)


def _mask_userinfo(match: "re.Match", sink: Optional[list]) -> str:
    prefix, userinfo = match.group(1), match.group(2)
    user, sep, password = userinfo.partition(":")
    if sep and password:
        if _ENV_REF.match(password):
            if sink is not None:
                sink.append(("env-reference", f"{prefix}{user}:{password}@"))
            return match.group(0)
        shown_user = user if len(user) < 20 or _ENV_REF.match(user) else redact(user)
        masked = f"{prefix}{shown_user}:{redact(password, 0)}@"
        if sink is not None:
            sink.append(("url-password", masked))
        return masked
    if _ENV_REF.match(user):
        if sink is not None:
            sink.append(("env-reference", f"{prefix}{user}@"))
        return match.group(0)
    if _token_like(user):
        masked = f"{prefix}{redact(user)}@"
        if sink is not None:
            sink.append(("url-token", masked))
        return masked
    return match.group(0)


def _masked(kind: str, label: str, value: str, sink: Optional[list]) -> str:
    if _ENV_REF.match(value):
        if sink is not None:
            sink.append(("env-reference", clip(label + value, 120)))
        return label + value
    masked = label + redact(value)
    if sink is not None:
        sink.append((kind, clip(masked, 160)))
    return masked


def _mask_value(kind: str, sink: Optional[list]):
    def repl(match: "re.Match") -> str:
        return _masked(kind, match.group(1), match.group(2), sink)
    return repl


def _mask_query(sink: Optional[list]):
    def repl(match: "re.Match") -> str:
        name = match.group(2).lower()
        if not (name in _SECRET_PARAM_NAMES or name.endswith("key")
                or any(word in name for word in _SECRET_PARAM_WORDS)):
            return match.group(0)
        return _masked("url-query-token", match.group(1), match.group(3), sink)
    return repl


def _mask_command(match: "re.Match") -> str:
    label, value = match.group(1), match.group(2)
    # Leave environment references, bare auth scheme words and already masked values.
    if (_ENV_REF.match(value) or value.lower() in _AUTH_SCHEMES or "\u2026" in value
            or not value.strip("*")):
        return match.group(0)
    return label + redact(value)


def _scrub_command(text: str) -> str:
    """Mask secret-named assignments and options in an install-script command."""
    text = _CMD_ASSIGN_RE.sub(_mask_command, text)
    if "-" in text:
        text = _CMD_OPTION_RE.sub(_mask_command, text)
        text = _CMD_USER_RE.sub(_mask_command, text)
    return text


def _scrub(text: str, sink: Optional[list] = None) -> str:
    """Mask credentials inside ``text``; found items go to ``sink`` in redacted form."""
    if "://" in text and "@" in text:
        text = _USERINFO_RE.sub(lambda m: _mask_userinfo(m, sink), text)
    if "=" in text and ("?" in text or "&" in text or ";" in text or "#" in text):
        text = _QUERY_PARAM_RE.sub(_mask_query(sink), text)
    if "uth" in text or "_password" in text or "UTH" in text:
        text = _AUTH_ASSIGN_RE.sub(_mask_value("auth-token", sink), text)
        text = _AUTH_HEADER_RE.sub(_mask_value("authorization-header", sink), text)
    return text


def _cut(text: str, limit: int, force: bool = False) -> str:
    """Cut to ``limit`` and blank a URL authority that the cut left unterminated.

    ``force`` says the text was already shortened by the caller, so its end is
    checked even when it fits the limit.
    """
    if len(text) <= limit and not force:
        return text
    return _DANGLING_RE.sub(r"\1[truncated]", text[:limit])


def _clip(text: str, limit: int) -> str:
    """Same result as :func:`raven.analyzers.base.clip`, without its per-character
    pass when the text is already printable (the usual case, and every field of
    every dependency goes through here)."""
    flat = " ".join(text[: max(limit * 4, 1024)].split())
    if not flat.isprintable():
        return clip(text, limit)
    return flat if len(flat) <= limit else flat[: max(limit - 1, 0)] + "\u2026"


def _s(value: Any, limit: int = MAX_SPEC_CHARS) -> str:
    """Bounded, single-line, credential-free text for result fields."""
    if value is None:
        return ""
    raw = value if isinstance(value, str) else str(value)
    return _clip(_scrub(_cut(raw, MAX_SCRUB_CHARS)), limit)


def _txt(value: Any) -> str:
    """A JSON/TOML scalar as text; containers and booleans become ''."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _d(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list:
    return value if isinstance(value, list) else []


def _items(value: Any) -> Iterator[tuple]:
    """(key, value) pairs of a mapping with string keys, bounded."""
    if not isinstance(value, dict):
        return
    for count, (key, item) in enumerate(value.items()):
        if count >= MAX_DEPENDENCIES:
            return
        if isinstance(key, str) and key:
            yield key, item


# --- URL and source helpers ---------------------------------------------------

_URL_HEAD = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]{0,30})://")
_SCP_LIKE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}@([A-Za-z0-9.\-]{1,255}):")
_HOST_OK = re.compile(r"^[a-z0-9._\-:]{1,255}$")
_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+", "registry+", "sparse+")
_GIT_PREFIXES = ("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "gist:", "hg+",
                 "svn+", "bzr+", "ssh://git@")
_PATH_PREFIXES = ("file:", "link:", "workspace:", "portal:", "path:", "project:", "./", "../",
                  "/", "~/", ".\\", "..\\", "~\\")
_HTTP_PREFIXES = ("http://", "git+http://", "git://", "hg+http://", "svn+http://", "bzr+http://",
                  "registry+http://", "sparse+http://")
_DOT_GIT = re.compile(r"\.git(?:[#@?/]|$)")
_DRIVE_PATH = re.compile(r"^[A-Za-z]:[\\/]")
_COMMIT_REF = re.compile(r"[#@=][0-9a-fA-F]{7,64}(?:$|[&#?])")


def _url_parts(url: str) -> tuple:
    """(scheme, host) of a URL-ish string, lower-cased; ('', '') when there is none."""
    whole = url.strip()
    text = whole[:MAX_URL_CHARS * 2]
    for prefix in _VCS_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    head = _URL_HEAD.match(text)
    if not head:
        scp = _SCP_LIKE.match(text)
        return ("ssh", scp.group(1).lower()) if scp else ("", "")
    rest = text[head.end():]
    end = len(rest)
    for stop in "/?#":
        pos = rest.find(stop)
        if 0 <= pos < end:
            end = pos
    if end == len(rest) and len(whole) > len(text):
        return head.group(1).lower(), ""
    hostport = rest[:end].rpartition("@")[2]
    if hostport.startswith("["):
        host = hostport[1:].partition("]")[0]
    else:
        host = hostport.partition(":")[0]
    host = host.lower().rstrip(".")
    return head.group(1).lower(), (host if _HOST_OK.match(host) else "")


def _is_git(source: str) -> bool:
    low = source.lower()
    return low.startswith(_GIT_PREFIXES) or bool(_DOT_GIT.search(low[:MAX_URL_CHARS]))


def _is_path(source: str) -> bool:
    return (source.startswith(_PATH_PREFIXES) or source in (".", "..")
            or bool(_DRIVE_PATH.match(source)))


def _is_plain_http(source: str) -> bool:
    return source.lower().startswith(_HTTP_PREFIXES)


def _is_public_host(host: str) -> bool:
    return host in _PUBLIC_HOSTS


def _is_internal_host(host: str) -> bool:
    if not host:
        return False
    if host == "localhost" or "." not in host:
        return True
    if host.rsplit(".", 1)[-1] in _INTERNAL_TLDS:
        return True
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() and len(p) <= 3 for p in parts):
        first, second = int(parts[0]), int(parts[1])
        return (first in (10, 127) or (first == 192 and second == 168)
                or (first == 172 and 16 <= second <= 31) or (first == 169 and second == 254))
    return False


def _deprecated_reason(host: str) -> str:
    if host in _DEPRECATED_HOSTS:
        return _DEPRECATED_HOSTS[host]
    for suffix, reason in _DEPRECATED_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return reason
    return ""


# --- parse state ------------------------------------------------------------

_KEY_TOKEN = re.compile(r"""\s{0,400}["']?([^\s"'=:,\[\]{}]{1,300})""")
_NAME_FIELD = re.compile(r"""\s{0,400}["']?name["']?\s{0,8}[:=]\s{0,8}["']([^"']{1,300})["']""")
_NAME_PREFIX = re.compile(r"[A-Za-z0-9@][A-Za-z0-9._/@\-]{0,299}")


class _LineIndex:
    """First-token lookup used to attach best-effort line numbers to JSON/TOML entries."""

    def __init__(self, lines: list) -> None:
        self._keys: dict = {}
        self._names: dict = {}
        for number, line in enumerate(lines, 1):
            if not line:
                continue
            named = _NAME_FIELD.match(line)
            if named:
                self._names.setdefault(named.group(1), number)
            token = _KEY_TOKEN.match(line)
            if not token:
                continue
            key = token.group(1)
            self._add(key, number)
            prefix = _NAME_PREFIX.match(key)
            if prefix and prefix.group(0) != key:
                self._add(prefix.group(0), number)

    def _add(self, key: str, number: int) -> None:
        found = self._keys.setdefault(key, [])
        if len(found) < 16:
            found.append(number)

    def find(self, token: str, after: int = 0) -> int:
        found = self._keys.get(token)
        if not found:
            return 0
        for number in found:
            if number >= after:
                return number
        return found[0]

    def named(self, name: str) -> int:
        return self._names.get(name, 0) or self.find(name)


class _Builder:
    """Mutable collection of everything a parser finds; ``build`` freezes it."""

    def __init__(self, kind: str, filename: str, text: str) -> None:
        self.kind = kind
        self.ecosystem, self.is_lock = _KIND_INFO[kind]
        self.filename = _s(filename, 300)
        self.text = text
        parts = text.split("\n", MAX_LINES)
        self.truncated = len(parts) > MAX_LINES
        self.lines: list = []
        self._long: dict = {}       # line number -> uncut text (minified JSON is one line)
        for number, part in enumerate(parts[:MAX_LINES], 1):
            part = part.rstrip("\r")
            if len(part) > MAX_LINE_CHARS:
                self._long[number] = part
            self.lines.append(_cut(part, MAX_LINE_CHARS))
        self._index: Optional[_LineIndex] = None
        self.name = ""
        self.version = ""
        self.format_version = ""
        self.deps: list = []
        self.registries: list = []
        self._registry_keys: set = set()
        self.scripts: list = []
        self.install_script_packages: list = []
        self.secrets: list = []
        self.directives: list = []
        self.declared: list = []
        self.default_registry: Optional[bool] = None
        self.flags: list = []
        self.integrity_checked = 0
        self.integrity_missing: list = []
        self.notes: list = []
        self.skipped = 0
        self._dep_overflow = False

    def index(self) -> _LineIndex:
        if self._index is None:
            self._index = _LineIndex(self.lines)
        return self._index

    def note(self, text: str) -> None:
        text = _s(text, 200)
        if text and text not in self.notes and len(self.notes) < MAX_NOTES:
            self.notes.append(text)

    def flag(self, text: str) -> None:
        text = _s(text, 200)
        if text and text not in self.flags and len(self.flags) < MAX_NOTES:
            self.flags.append(text)

    def dep(self, name: Any, *, spec: Any = "", resolved: Any = "", scope: str = "runtime",
            source: Any = None, integrity: Any = "", line: int = 0,
            direct: Optional[bool] = None, marker: Any = "") -> None:
        if len(self.deps) >= MAX_DEPENDENCIES:
            self._dep_overflow = True
            return
        name = _s(name, MAX_NAME_CHARS)
        if not name:
            self.skipped += 1
            return
        source_text = _s(source, MAX_URL_CHARS) if source else ""
        self.deps.append(Dependency(
            name=name,
            version_spec=_s(spec),
            resolved_version=_s(resolved, 128),
            ecosystem=self.ecosystem,
            scope=scope if scope in SCOPES else "runtime",
            source=source_text or None,
            integrity=_s(integrity, 256),
            line=int(line) if isinstance(line, int) and line > 0 else 0,
            direct=direct,
            marker=_s(marker, 256),
        ))

    def registry(self, url: Any, kind: str, name: Any = "", line: int = 0) -> None:
        raw = _txt(url).strip()
        label = _s(name, 128)
        if not raw and not label:
            return
        scheme, host = _url_parts(raw) if raw else ("", "")
        shown = _s(raw, MAX_URL_CHARS)
        key = (kind, shown, label)
        if key in self._registry_keys or len(self.registries) >= MAX_REGISTRIES:
            return
        self._registry_keys.add(key)
        self.registries.append(Registry(shown, kind, label, line, scheme, host))

    def script(self, name: Any, command: Any = "", line: int = 0) -> None:
        if len(self.scripts) < MAX_SCRIPTS:
            text = _scrub_command(_scrub(_cut(_txt(command), MAX_SCRUB_CHARS)))
            self.scripts.append(Script(_s(name, 80), clip(text, 200), line))

    def directive(self, kind: str, subject: Any, target: Any = "", line: int = 0) -> None:
        if len(self.directives) < MAX_DIRECTIVES:
            self.directives.append(Directive(kind, _s(subject, MAX_NAME_CHARS),
                                             _s(target, MAX_URL_CHARS), line))

    def secret(self, kind: str, redacted: str, line: int = 0) -> None:
        if len(self.secrets) < MAX_SECRETS:
            item = EmbeddedSecret(kind, clip(redacted, 200), line)
            if item not in self.secrets:
                self.secrets.append(item)

    def expect_integrity(self, label: str, integrity: Any) -> None:
        self.integrity_checked += 1
        if not integrity and len(self.integrity_missing) < MAX_DEPENDENCIES:
            self.integrity_missing.append(_s(label, MAX_NAME_CHARS))

    def scan_secrets(self) -> None:
        """Look for credentials on every line (bounded); only redacted forms are kept."""
        for number, line in enumerate(self.lines, 1):
            if len(self.secrets) >= MAX_SECRETS:
                break
            line = self._long.get(number, line)
            if not (("@" in line and "://" in line) or "uth" in line or "UTH" in line
                    or "_password" in line
                    or ("=" in line and ("?" in line or "&" in line or "#" in line))):
                continue
            sink: list = []
            _scrub(line, sink)
            for kind, redacted in sink:
                self.secret(kind, redacted, number)

    def build(self) -> Manifest:
        if self.truncated:
            self.note(f"only the first {MAX_LINES} lines were read")
        if self._dep_overflow:
            self.note(f"only the first {MAX_DEPENDENCIES} dependencies were kept")
        if self.skipped:
            self.note(f"{self.skipped} entries could not be read and were skipped")
        return Manifest(
            kind=self.kind,
            ecosystem=self.ecosystem,
            filename=self.filename,
            is_lock=self.is_lock,
            name=_s(self.name, MAX_NAME_CHARS),
            version=_s(self.version, 128),
            format_version=_s(self.format_version, 64),
            dependencies=tuple(self.deps),
            registries=tuple(self.registries),
            scripts=tuple(self.scripts),
            install_script_packages=tuple(self.install_script_packages[:MAX_DEPENDENCIES]),
            secrets=tuple(self.secrets),
            directives=tuple(self.directives),
            declared=tuple(self.declared),
            default_registry=self.default_registry,
            flags=tuple(self.flags),
            integrity_checked=self.integrity_checked,
            integrity_missing=tuple(self.integrity_missing),
            notes=tuple(self.notes),
        )


def _load_json(text: str, what: str) -> dict:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError, MemoryError):
        raise ManifestError(f"{what}: not valid JSON", "malformed") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{what}: top level is not a JSON object", "malformed")
    return data


def _load_toml(text: str, what: str) -> dict:
    try:
        return tomllib.loads(text)
    except (ValueError, RecursionError, MemoryError):
        raise ManifestError(f"{what}: not valid TOML", "malformed") from None


# --- npm --------------------------------------------------------------------

_NPM_NAME = re.compile(r"^(?:@[A-Za-z0-9~._\-]{1,100}/)?[A-Za-z0-9~._\-]{1,214}$")
_NPM_EXACT = re.compile(r"^[v=]{0,2}(\d{1,9}\.\d{1,9}\.\d{1,9}(?:[\-+][0-9A-Za-z.+\-]{1,100})?)$")
_NPM_SOURCE_PREFIXES = ("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "gist:",
                        "http://", "https://", "file:", "link:", "workspace:", "portal:",
                        "patch:", "./", "../", "~/", "/")
_GITHUB_SHORTHAND = re.compile(r"^[A-Za-z0-9_.\-]{1,100}/[A-Za-z0-9_.\-]{1,100}(?:#[^\s]{1,200})?$")
_DIST_TAG = re.compile(r"^[A-Za-z][A-Za-z0-9._\-]{0,60}$")
_NPM_PLAIN_RANGE = re.compile(r"^(?:[~=v]{0,2}\d|[xX*]$|latest$|next$)")


def _npm_alias(name: str, spec: str) -> tuple:
    """Resolve ``"alias": "npm:real@range"`` to (real name, range).

    ``npm:1.2.3``, ``npm:^1.0`` and ``npm:latest`` are the npm protocol in front
    of a plain range, not an alias: the name is kept and the range returned.
    """
    if not spec.startswith("npm:"):
        return name, spec
    rest = spec[4:]
    at = rest.find("@", 1)
    real = rest[:at] if at > 0 else rest
    if _NPM_NAME.match(real) and (at > 0 or not _NPM_PLAIN_RANGE.match(real)):
        return real, (rest[at + 1:] if at > 0 else "")
    return name, rest


def _npm_source(spec: str) -> Optional[str]:
    if spec.startswith(_NPM_SOURCE_PREFIXES):
        return spec
    if _GITHUB_SHORTHAND.match(spec):
        return "github:" + spec
    return None


def _npm_exact(spec: str) -> str:
    match = _NPM_EXACT.match(spec.strip())
    return match.group(1) if match else ""


def _parse_package_json(b: _Builder) -> None:
    data = _load_json(b.text, "package.json")
    index = b.index()
    b.name = _txt(data.get("name"))
    b.version = _txt(data.get("version"))
    for section, scope in _NPM_SECTIONS:
        start = index.find(section)
        for name, value in _items(data.get(section)):
            spec = _txt(value).strip()
            real, rng = _npm_alias(name, spec)
            b.dep(real, spec=spec, resolved=_npm_exact(rng), scope=scope,
                  source=_npm_source(rng), line=index.find(name, start), direct=True)
    scripts = _d(data.get("scripts"))
    for key in _NPM_INSTALL_SCRIPTS:
        if isinstance(scripts.get(key), str):
            b.script(key, scripts[key], index.find(key, index.find("scripts")))
    publish = _txt(_d(data.get("publishConfig")).get("registry"))
    if publish:
        b.registry(publish, "publish", line=index.find("registry"))
    if data.get("workspaces"):
        b.flag("workspaces")


def _lock_scope(entry: dict) -> str:
    if entry.get("dev") is True or entry.get("devOptional") is True:
        return "dev"
    if entry.get("optional") is True:
        return "optional"
    if entry.get("peer") is True:
        return "peer"
    return "runtime"


def _parse_package_lock(b: _Builder) -> None:
    data = _load_json(b.text, "package-lock.json")
    index = b.index()
    b.name = _txt(data.get("name"))
    b.version = _txt(data.get("version"))
    b.format_version = _txt(data.get("lockfileVersion"))
    packages = data.get("packages")
    if isinstance(packages, dict):
        _package_lock_packages(b, packages, index)
    else:
        _package_lock_tree(b, _d(data.get("dependencies")), index)


def _package_lock_packages(b: _Builder, packages: dict, index: _LineIndex) -> None:
    root = _d(packages.get(""))
    b.name = b.name or _txt(root.get("name"))
    b.version = b.version or _txt(root.get("version"))
    requested: dict = {}
    for section, scope in _NPM_SECTIONS:
        for name, value in _items(root.get(section)):
            requested.setdefault(name, (_txt(value), scope))
    for name, (spec, scope) in requested.items():
        if scope in ("runtime", "dev"):
            entry = _d(packages.get("node_modules/" + name))
            real = _txt(entry.get("name")) or _npm_alias(name, spec)[0]
            b.declared.append(_s(real, MAX_NAME_CHARS))
    local = 0
    for key, value in _items(packages):
        entry = _d(value)
        if "node_modules/" not in key:
            local += 1
            continue
        key_name = key.rsplit("node_modules/", 1)[1]
        name = _txt(entry.get("name")) or key_name
        version = _txt(entry.get("version"))
        resolved = _txt(entry.get("resolved"))
        integrity = _txt(entry.get("integrity"))
        top_level = key == "node_modules/" + key_name
        direct = top_level and key_name in requested
        source: Optional[str] = resolved or None
        if entry.get("link") is True:
            source = "link:" + resolved
        elif resolved.startswith(("http://", "https://")) and not _is_git(resolved):
            b.expect_integrity(f"{name}@{version}", integrity)
        if entry.get("hasInstallScript") is True:
            b.install_script_packages.append(_s(f"{name}@{version}", MAX_NAME_CHARS))
        b.dep(name, spec=requested[key_name][0] if direct else "", resolved=version,
              scope=_lock_scope(entry), source=source, integrity=integrity,
              line=index.find(key), direct=direct)
    if local:
        b.note(f"{local} workspace package entries are local and were not listed")


def _package_lock_tree(b: _Builder, tree: dict, index: _LineIndex) -> None:
    """lockfileVersion 1: nested ``dependencies`` objects; direct/transitive is not stated."""
    stack = [(name, _d(value), 0) for name, value in reversed(list(_items(tree)))]
    while stack:
        name, entry, depth = stack.pop()
        version = _txt(entry.get("version"))
        resolved = _txt(entry.get("resolved"))
        integrity = _txt(entry.get("integrity"))
        source: Optional[str] = resolved or None
        if _npm_source(version):
            source, version = _npm_source(version), ""
        elif resolved.startswith(("http://", "https://")) and not _is_git(resolved):
            b.expect_integrity(f"{name}@{version}", integrity)
        b.dep(name, resolved=version, scope=_lock_scope(entry), source=source,
              integrity=integrity, line=index.find(name))
        if depth + 1 < MAX_DEPTH:
            for child, value in reversed(list(_items(entry.get("dependencies")))):
                stack.append((child, _d(value), depth + 1))


def _yarn_spec(spec: str) -> tuple:
    """(name, range) of one ``name@range`` header item; alias ranges give the real name."""
    spec = spec.strip().strip('"').strip("'")
    at = spec.find("@", 1)
    if at < 0:
        return spec, ""
    name, rng = spec[:at], spec[at + 1:]
    if rng.startswith("npm:"):
        return _npm_alias(name, rng)
    return name, rng


def _parse_yarn_lock(b: _Builder) -> None:
    berry = False
    current: Optional[dict] = None
    section = ""

    def flush() -> None:
        if not current or not current.get("name"):
            return
        name = current["name"]
        version = current.get("version", "")
        resolved = current.get("resolved", "")
        integrity = current.get("integrity", "") or current.get("checksum", "")
        source: Optional[str] = resolved or None
        resolution = current.get("resolution", "")
        if resolution:
            ref = resolution[resolution.find("@", 1) + 1:] if resolution.find("@", 1) > 0 else ""
            if ref and not ref.startswith("npm:"):
                source = ref
            elif ref and current.get("linkType", "hard") == "hard":
                b.expect_integrity(f"{name}@{version}", integrity)
        elif (resolved.startswith(("http://", "https://")) and not _is_git(resolved)
              and "#" not in resolved):
            # Old yarn v1 files carry the tarball SHA-1 as the URL fragment instead.
            b.expect_integrity(f"{name}@{version}", integrity)
        b.dep(name, spec=", ".join(current["ranges"][:8]), resolved=version, source=source,
              integrity=integrity, line=current["line"])

    for number, line in enumerate(b.lines, 1):
        if not line.strip():
            continue
        if line.startswith("#"):
            if "yarn lockfile v1" in line:
                b.format_version = "1"
            continue
        if not line.startswith((" ", "\t")):
            flush()
            current, section = None, ""
            head = line.rstrip()
            if not head.endswith(":"):
                b.skipped += 1
                continue
            head = head[:-1]
            if head == "__metadata":
                berry = True
                section = "__metadata"
                continue
            names, ranges = [], []
            for item in head.split(", ")[:64]:
                name, rng = _yarn_spec(item)
                if name:
                    names.append(name)
                    ranges.append(rng)
            if names:
                current = {"name": names[0], "ranges": ranges, "line": number}
            else:
                b.skipped += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent != 2:
            continue
        body = line.strip()
        key, _, value = body.partition(" ")
        key = key.rstrip(":").strip('"')
        value = value.strip().strip('"').strip("'")
        if section == "__metadata":
            if key == "version":
                b.format_version = "berry-" + value
            continue
        if current is not None and key in ("version", "resolved", "integrity", "checksum",
                                           "resolution", "linkType"):
            current.setdefault(key, value)
    flush()
    if berry and not b.format_version:
        b.format_version = "berry"


def _yaml_key_value(body: str) -> Optional[tuple]:
    if body[0] in "'\"":
        end = body.find(body[0], 1)
        if end < 0 or body[end + 1:end + 2] != ":":
            return None
        return body[1:end], body[end + 2:].strip()
    pos = body.find(": ")
    if pos >= 0:
        return body[:pos], body[pos + 2:].strip()
    if body.endswith(":"):
        return body[:-1], ""
    return None


def _yaml_scalar(value: str) -> str:
    if len(value) >= 2 and value[0] in "'\"" and value[-1] == value[0]:
        return value[1:-1]
    hash_pos = value.find(" #")
    return value[:hash_pos].rstrip() if hash_pos >= 0 else value


def _yaml_flow_map(value: str) -> dict:
    out: dict = {}
    last = ""
    for part in value.strip()[1:].rstrip("}").split(", ")[:64]:
        key, sep, item = part.partition(": ")
        if sep:
            last = key.strip()
            out[last] = _yaml_scalar(item.strip())
        elif last:
            out[last] = out[last] + ", " + part
    return out


def _mini_yaml(lines: list) -> dict:
    """Read the block-mapping subset of YAML that pnpm writes (lists are skipped)."""
    root: dict = {}
    stack: list = [(-1, root)]
    for raw in lines:
        body = raw.strip()
        if not body or body[0] == "#" or body[0] == "-":
            continue
        pair = _yaml_key_value(body)
        if pair is None:
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        while len(stack) > 1 and stack[-1][0] >= indent:
            stack.pop()
        if len(stack) > MAX_DEPTH:
            continue
        key, value = pair
        parent = stack[-1][1]
        if value == "":
            child: dict = {}
            parent[key] = child
            stack.append((indent, child))
        elif value.startswith("{"):
            parent[key] = _yaml_flow_map(value)
        else:
            parent[key] = _yaml_scalar(value)
    return root


def _pnpm_key(key: str) -> tuple:
    """(name, version) from a ``packages:`` key of any pnpm lock generation."""
    key = key.lstrip("/")
    paren = key.find("(")
    if paren > 0:
        key = key[:paren]
    at = key.find("@", 1)
    if at > 0:
        return key[:at], key[at + 1:]
    name, _, version = key.rpartition("/")
    return name, version.split("_", 1)[0]


def _parse_pnpm_lock(b: _Builder) -> None:
    tree = _mini_yaml(b.lines)
    b.format_version = _txt(tree.get("lockfileVersion"))
    index = b.index()
    specifiers = _d(tree.get("specifiers"))
    requested: dict = {}

    def importer(node: dict) -> None:
        for section, scope in _NPM_SECTIONS:
            for name, value in _items(node.get(section)):
                if isinstance(value, dict):
                    spec, version = _txt(value.get("specifier")), _txt(value.get("version"))
                else:
                    spec, version = _txt(specifiers.get(name)), _txt(value)
                requested.setdefault(name, (spec, version.split("(", 1)[0].split("_", 1)[0], scope))

    importer(tree)
    for _key, node in _items(tree.get("importers")):
        importer(_d(node))
    for name, (spec, version, scope) in requested.items():
        if version.startswith(("link:", "file:", "workspace:")):
            b.dep(name, spec=spec, scope=scope, source=version, line=index.find(name),
                  direct=True)
        elif scope in ("runtime", "dev"):
            b.declared.append(_s(_npm_alias(name, spec)[0], MAX_NAME_CHARS))
    for key, value in _items(tree.get("packages")):
        entry = _d(value)
        name, version = _pnpm_key(key)
        name = _txt(entry.get("name")) or name
        version = _txt(entry.get("version")) or version
        resolution = _d(entry.get("resolution"))
        integrity = _txt(resolution.get("integrity"))
        source: Optional[str] = _txt(resolution.get("tarball")) or None
        repo = _txt(resolution.get("repo"))
        if repo:
            source = ("" if _is_git(repo) else "git+") + repo + "#" + _txt(resolution.get("commit"))
        elif _txt(resolution.get("type")) == "directory":
            source = "file:" + _txt(resolution.get("directory"))
        else:
            b.expect_integrity(f"{name}@{version}", integrity)
        scope = "dev" if entry.get("dev") == "true" else (
            "optional" if entry.get("optional") == "true" else "runtime")
        want = requested.get(name)
        direct = bool(want) and want[1] == version
        if entry.get("requiresBuild") == "true":
            b.install_script_packages.append(_s(f"{name}@{version}", MAX_NAME_CHARS))
        b.dep(name, spec=want[0] if direct else "", resolved=version, scope=scope,
              source=source, integrity=integrity, line=index.find(key), direct=direct)


_NPMRC_LINE = re.compile(r"^\s{0,40}([^\s=;#][^=\s]{0,300})\s{0,8}=")


def _parse_npmrc(b: _Builder) -> None:
    for number, line in enumerate(b.lines, 1):
        match = _NPMRC_LINE.match(line)
        if not match:
            continue
        key, value = match.group(1), line[match.end():].strip().strip('"').strip("'")
        if key == "registry":
            b.registry(value, "index", line=number)
            b.default_registry = _is_public_host(_url_parts(value)[1])
        elif key.startswith("@") and key.endswith(":registry"):
            b.registry(value, "scope-registry", name=key[:-len(":registry")], line=number)
        elif key == "strict-ssl" and value.lower() == "false":
            b.flag("strict-ssl-disabled")
    if b.default_registry is None:
        b.default_registry = True


# --- Python -----------------------------------------------------------------

_REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]{0,213})\s{0,8}(\[[^\]]{0,300}\])?\s{0,8}")
_REQ_OPTION = re.compile(r"^--?[A-Za-z][A-Za-z0-9\-]{0,39}$")
_URL_AUTHORITY = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]{0,30}://[^/?#\\]{0,8192}")
_REQ_DIRECT = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.\-]{0,30}://|git\+|hg\+|svn\+|bzr\+|file:"
                         r"|\.{1,2}[/\\]|/|~[/\\]|[A-Za-z]:[/\\])")
_REQ_EGG = re.compile(r"[#&]egg=([A-Za-z0-9][A-Za-z0-9._\-]{0,213})")
_REQ_EXACT = re.compile(r"^={2,3}\s{0,4}([A-Za-z0-9][A-Za-z0-9.+!_\-]{0,100})$")
_REQ_VALUE_OPTIONS = {
    "-i": "index", "--index-url": "index", "--extra-index-url": "extra-index",
    "-f": "find-links", "--find-links": "find-links", "--trusted-host": "trusted-host",
    "-r": "include", "--requirement": "include", "-c": "constraint", "--constraint": "constraint",
    "-e": "editable", "--editable": "editable",
}
_REQ_DEV_NAME = re.compile(r"(?i)(?:^|[^a-z])(?:dev|develop|development|test|tests|testing|lint"
                           r"|docs?|ci|typing|bench)(?:[^a-z]|$)")
_ARCHIVE_SUFFIX = re.compile(r"(?i)\.(?:git|whl|zip|tar\.gz|tgz|tar\.bz2|tar\.xz|tar|egg)$")


def _direct_reference_name(url: str) -> str:
    egg = _REQ_EGG.search(url[:MAX_URL_CHARS * 2])
    if egg:
        return egg.group(1)
    # The name comes from the path only: the authority may carry user info.
    path = _URL_AUTHORITY.sub("", url.split("#", 1)[0].split("?", 1)[0]).rstrip("/\\")
    at = path.rfind("@")
    if at > path.rfind("/") and at > 0:
        path = path[:at]
    tail = re.split(r"[/\\]", path)[-1][:300]
    tail = _ARCHIVE_SUFFIX.sub("", tail)
    versioned = re.match(r"^([A-Za-z0-9][A-Za-z0-9._]{0,200}?)-\d", tail)
    if versioned:
        tail = versioned.group(1)
    return tail if re.match(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,213}$", tail) else "(unnamed)"


def _requirement(b: _Builder, text: str, *, scope: str, line: int, direct: Optional[bool],
                 hashes: Iterable = (), editable: bool = False, check_hash: bool = False) -> bool:
    """Parse one PEP 508 style requirement string; False when it cannot be read."""
    text = text.strip()
    integrity = next(iter(hashes), "")
    if not text:
        return False
    if editable or _REQ_DIRECT.match(text):
        url, _, marker = text.partition(" ;")
        url = url.strip()
        b.dep(_direct_reference_name(url), scope=scope, source=url, integrity=integrity,
              line=line, direct=direct, marker=marker.strip())
        return True
    match = _REQ_NAME.match(text)
    if not match:
        return False
    name, rest = match.group(1), text[match.end():].strip()
    if rest.startswith("@"):
        url, _, marker = rest[1:].partition(" ;")
        b.dep(name, scope=scope, source=url.strip(), integrity=integrity, line=line,
              direct=direct, marker=marker.strip())
        return True
    spec, _, marker = rest.partition(";")
    spec = spec.strip()
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1].strip()
    if spec and spec[0] not in "<>=!~":
        return False
    exact = _REQ_EXACT.match(spec)
    resolved = exact.group(1) if exact and "*" not in spec else ""
    if check_hash:
        b.expect_integrity(f"{name}{spec}", integrity)
    b.dep(name, spec=spec, resolved=resolved, scope=scope, integrity=integrity, line=line,
          direct=direct, marker=marker.strip())
    return True


def _requirement_options(b: _Builder, tokens: list, number: int, scope: str) -> None:
    position = 0
    while position < len(tokens):
        token = tokens[position]
        position += 1
        option, sep, value = token.partition("=")
        if not sep and not option.startswith("--") and len(option) > 2:
            option, value, sep = option[:2], option[2:], "="
        role = _REQ_VALUE_OPTIONS.get(option)
        if role is None:
            if option in ("--no-index", "--require-hashes", "--pre"):
                b.flag(option[2:])
            elif _REQ_OPTION.match(option):
                b.note("option " + option)
            else:
                b.skipped += 1
            continue
        if not sep:
            if position >= len(tokens):
                b.skipped += 1
                return
            value = tokens[position]
            position += 1
        if role in ("index", "extra-index", "find-links"):
            b.registry(value, role, line=number)
            if role == "index":
                b.default_registry = False
        elif role == "trusted-host":
            b.flag("trusted-host:" + value.rpartition("@")[2])
        elif role in ("include", "constraint"):
            b.directive(role, value, line=number)
        else:
            _requirement(b, " ".join([value] + tokens[position:]), scope=scope, line=number,
                         direct=None, editable=True)
            return


def _parse_requirements(b: _Builder) -> None:
    scope = "dev" if _REQ_DEV_NAME.search(_basename(b.filename)) else "runtime"
    pending: list = []          # (text, line, hashes) of plain requirements
    saw_hash = False
    buffer, start = "", 0
    for number, raw in enumerate(b.lines, 1):
        line = raw.strip()
        if buffer:
            line = _cut(buffer + " " + line, MAX_LINE_CHARS)
        else:
            start = number
        if line.endswith("\\"):
            buffer = line[:-1].rstrip()
            continue
        buffer = ""
        if not line or line.startswith("#"):
            continue
        comment = line.find(" #")
        if comment >= 0:
            line = line[:comment].rstrip()
        if line.startswith("-"):
            _requirement_options(b, line.split()[:64], start, scope)
            continue
        option_at = line.find(" --")
        hashes = []
        if option_at >= 0:
            tokens = line[option_at:].split()[:64]
            for pos, token in enumerate(tokens):
                if token.startswith("--hash="):
                    hashes.append(token[7:])
                elif token == "--hash" and pos + 1 < len(tokens):
                    hashes.append(tokens[pos + 1])
            line = line[:option_at]
        saw_hash = saw_hash or bool(hashes)
        pending.append((line, start, hashes))
    check = saw_hash or "require-hashes" in b.flags
    for text, number, hashes in pending:
        if not _requirement(b, text, scope=scope, line=number, direct=None, hashes=hashes,
                            check_hash=check):
            b.skipped += 1
    if b.default_registry is None:
        b.default_registry = "no-index" not in b.flags
    elif any(r.kind == "index" and _is_public_host(r.host) for r in b.registries):
        b.default_registry = True


def _parse_pipfile_lock(b: _Builder) -> None:
    data = _load_json(b.text, "Pipfile.lock")
    index = b.index()
    meta = _d(data.get("_meta"))
    b.format_version = _txt(meta.get("pipfile-spec"))
    sources: dict = {}
    for entry in _l(meta.get("sources"))[:MAX_REGISTRIES]:
        entry = _d(entry)
        name, url = _txt(entry.get("name")), _txt(entry.get("url"))
        sources[name] = url
        b.registry(url, "source", name=name, line=index.find("url"))
        if entry.get("verify_ssl") is False:
            b.flag("verify-ssl-disabled:" + name)
    b.default_registry = False if sources else None
    for section, scope in (("default", "runtime"), ("develop", "dev")):
        for name, value in _items(data.get(section)):
            entry = _d(value)
            spec = _txt(entry.get("version"))
            exact = _REQ_EXACT.match(spec)
            hashes = [h for h in _l(entry.get("hashes")) if isinstance(h, str)]
            source: Optional[str] = None
            git = _txt(entry.get("git"))
            local = _txt(entry.get("path")) or _txt(entry.get("file"))
            if git:
                source = ("" if _is_git(git) else "git+") + git
                if _txt(entry.get("ref")):
                    source += "@" + _txt(entry.get("ref"))
            elif local:
                source = local if _REQ_DIRECT.match(local) else "./" + local
            else:
                if _txt(entry.get("index")) in sources:
                    source = sources[_txt(entry.get("index"))]
                b.expect_integrity(f"{name}{spec}", hashes)
            b.dep(name, spec=spec, resolved=exact.group(1) if exact else "", scope=scope,
                  source=source, integrity=hashes[0] if hashes else "",
                  line=index.find(name), marker=_txt(entry.get("markers")))


def _poetry_dependency(b: _Builder, name: str, value: Any, scope: str, sources: dict,
                       line: int) -> None:
    for item in (value if isinstance(value, list) else [value])[:16]:
        if isinstance(item, str):
            b.dep(name, spec=item, resolved=_poetry_exact(item), scope=scope, line=line,
                  direct=True)
            continue
        entry = _d(item)
        spec = _txt(entry.get("version"))
        source: Optional[str] = None
        if _txt(entry.get("git")):
            git = _txt(entry.get("git"))
            source = ("" if _is_git(git) else "git+") + git
            ref = _txt(entry.get("rev")) or _txt(entry.get("tag")) or _txt(entry.get("branch"))
            if ref:
                source += "@" + ref
        elif _txt(entry.get("path")):
            path = _txt(entry.get("path"))
            source = path if _REQ_DIRECT.match(path) else "./" + path
        elif _txt(entry.get("url")):
            source = _txt(entry.get("url"))
        elif _txt(entry.get("source")):
            source = sources.get(_txt(entry.get("source"))) or None
        own_scope = "optional" if entry.get("optional") is True and scope == "runtime" else scope
        b.dep(name, spec=spec, resolved=_poetry_exact(spec), scope=own_scope, source=source,
              line=line, direct=True, marker=_txt(entry.get("markers")))


def _poetry_exact(spec: str) -> str:
    match = re.match(r"^(?:==\s{0,4})?(\d{1,9}(?:\.\d{1,9}){1,4}(?:[A-Za-z0-9.+!_\-]{0,60})?)$",
                     spec.strip())
    return match.group(1) if match else ""


def _parse_pyproject(b: _Builder) -> None:
    data = _load_toml(b.text, "pyproject.toml")
    index = b.index()
    project = _d(data.get("project"))
    tool = _d(data.get("tool"))
    poetry = _d(tool.get("poetry"))
    b.name = _txt(project.get("name")) or _txt(poetry.get("name"))
    b.version = _txt(project.get("version")) or _txt(poetry.get("version"))
    b.default_registry = True

    def pep508(items: Any, scope: str) -> None:
        for item in _l(items)[:MAX_DEPENDENCIES]:
            if not isinstance(item, str):
                continue
            head = _REQ_NAME.match(item.strip())
            line = index.find(head.group(1)) if head else 0
            if not _requirement(b, item, scope=scope, line=line, direct=True):
                b.skipped += 1

    pep508(project.get("dependencies"), "runtime")
    for _group, items in _items(project.get("optional-dependencies")):
        pep508(items, "optional")
    pep508(_d(data.get("build-system")).get("requires"), "dev")
    for _group, items in _items(data.get("dependency-groups")):
        pep508(items, "dev")
    for _group, items in _items(_d(tool.get("pdm")).get("dev-dependencies")):
        pep508(items, "dev")
    pep508(_d(tool.get("uv")).get("dev-dependencies"), "dev")

    sources: dict = {}
    for entry in _l(poetry.get("source"))[:MAX_REGISTRIES]:
        entry = _d(entry)
        name, url = _txt(entry.get("name")), _txt(entry.get("url"))
        sources[name] = url
        b.registry(url, "source", name=name, line=index.named(name))
        if entry.get("default") is True or _txt(entry.get("priority")) in ("default", "primary"):
            b.default_registry = _is_public_host(_url_parts(url)[1])
    for entry in _l(_d(tool.get("uv")).get("index"))[:MAX_REGISTRIES]:
        entry = _d(entry)
        b.registry(_txt(entry.get("url")), "source", name=_txt(entry.get("name")),
                   line=index.named(_txt(entry.get("name"))))
        if entry.get("default") is True:
            b.default_registry = _is_public_host(_url_parts(_txt(entry.get("url")))[1])
    for entry in _l(_d(tool.get("pdm")).get("source"))[:MAX_REGISTRIES]:
        entry = _d(entry)
        b.registry(_txt(entry.get("url")), "source", name=_txt(entry.get("name")),
                   line=index.named(_txt(entry.get("name"))))
        if entry.get("verify_ssl") is False:
            b.flag("verify-ssl-disabled:" + _txt(entry.get("name")))

    for name, value in _items(poetry.get("dependencies")):
        if name.lower() != "python":
            _poetry_dependency(b, name, value, "runtime", sources, index.find(name))
    for name, value in _items(poetry.get("dev-dependencies")):
        _poetry_dependency(b, name, value, "dev", sources, index.find(name))
    for group, body in _items(poetry.get("group")):
        scope = "runtime" if group == "main" else "dev"
        for name, value in _items(_d(body).get("dependencies")):
            _poetry_dependency(b, name, value, scope, sources, index.find(name))


def _package_header_lines(lines: list) -> list:
    return [n for n, line in enumerate(lines, 1) if line.startswith("[[package]]")]


def _parse_poetry_lock(b: _Builder) -> None:
    data = _load_toml(b.text, "poetry.lock")
    headers = _package_header_lines(b.lines)
    metadata = _d(data.get("metadata"))
    b.format_version = _txt(metadata.get("lock-version"))
    old_files = _d(metadata.get("files"))
    seen_default = False
    for position, value in enumerate(_l(data.get("package"))[:MAX_DEPENDENCIES]):
        entry = _d(value)
        name, version = _txt(entry.get("name")), _txt(entry.get("version"))
        files = _l(entry.get("files")) or _l(old_files.get(name))
        hashes = [_txt(_d(f).get("hash")) for f in files[:64] if _txt(_d(f).get("hash"))]
        origin = _d(entry.get("source"))
        kind, url = _txt(origin.get("type")), _txt(origin.get("url"))
        source: Optional[str] = None
        if kind == "git":
            ref = _txt(origin.get("resolved_reference")) or _txt(origin.get("reference"))
            source = ("" if _is_git(url) else "git+") + url + ("@" + ref if ref else "")
        elif kind in ("directory", "file"):
            source = url if _REQ_DIRECT.match(url) else "./" + url
        elif kind == "url":
            source = url
        else:
            if kind == "legacy" and url:
                source = url
                b.registry(url, "source", name=_txt(origin.get("reference")))
            else:
                seen_default = True
            b.expect_integrity(f"{name}@{version}", hashes)
        groups = [g for g in _l(entry.get("groups")) if isinstance(g, str)]
        if _txt(entry.get("category")) == "dev" or (groups and "main" not in groups):
            scope = "dev"
        elif entry.get("optional") is True:
            scope = "optional"
        else:
            scope = "runtime"
        b.dep(name, spec="", resolved=version, scope=scope, source=source,
              integrity=hashes[0] if hashes else "",
              line=headers[position] if position < len(headers) else 0)
    if seen_default:
        b.default_registry = True


# --- Go ---------------------------------------------------------------------

def _go_tokens(text: str) -> list:
    return [t.strip('"`') for t in text.split()[:16]]


def _parse_go_mod(b: _Builder) -> None:
    requires: list = []         # (path, version, indirect, line)
    replaces: list = []         # (old, old_version, new, new_version, line)
    block = ""
    for number, raw in enumerate(b.lines, 1):
        line, _, comment = raw.partition("//")
        line = line.strip()
        if not line:
            continue
        if block:
            if line.startswith(")"):
                block = ""
                continue
            verb, body = block, line
        else:
            verb, _, body = line.replace("\t", " ").partition(" ")
            body = body.strip()
            if body == "(" or (body == "" and verb.endswith("(")):
                block = verb.rstrip("(")
                continue
        tokens = _go_tokens(body)
        if verb == "module" and tokens:
            b.name = tokens[0]
        elif verb in ("go", "toolchain") and tokens:
            if verb == "go":
                b.format_version = "go " + tokens[0]
        elif verb == "require":
            if len(tokens) >= 2:
                requires.append((tokens[0], tokens[1], "indirect" in comment, number))
            else:
                b.skipped += 1
        elif verb == "replace":
            if "=>" in tokens:
                arrow = tokens.index("=>")
                old, new = tokens[:arrow], tokens[arrow + 1:]
                if old and new:
                    replaces.append((old[0], old[1] if len(old) > 1 else "", new[0],
                                     new[1] if len(new) > 1 else "", number))
                    b.directive("replace", " ".join(old[:2]), " ".join(new[:2]), number)
                    continue
            b.skipped += 1
        elif verb in ("exclude", "retract"):
            b.directive(verb, " ".join(tokens[:2]), line=number)
        elif verb not in ("godebug", "tool", "ignore"):
            b.skipped += 1
    swap: dict = {}
    for old, old_version, new, new_version, _line in replaces:
        target = new if _is_path(new) else (new + ("@" + new_version if new_version else ""))
        swap[(old, old_version)] = target
    for path, version, indirect, number in requires:
        source = swap.get((path, version)) or swap.get((path, ""))
        b.dep(path, spec=version, resolved=version, source=source, line=number,
              direct=not indirect)


# --- XML (Maven, NuGet) -------------------------------------------------------

class _Node:
    __slots__ = ("tag", "attrs", "children", "parts", "size", "line", "clipped")

    def __init__(self, tag: str, attrs: dict, line: int) -> None:
        self.tag = tag
        self.attrs = attrs
        self.children: list = []
        self.parts: list = []
        self.size = 0
        self.line = line
        self.clipped = False

    @property
    def text(self) -> str:
        return _cut("".join(self.parts).strip(), MAX_LINE_CHARS, self.clipped)

    def child(self, tag: str) -> Optional["_Node"]:
        for node in self.children:
            if node.tag == tag:
                return node
        return None

    def value(self, tag: str) -> str:
        node = self.child(tag)
        return node.text if node is not None else ""


def _parse_xml(text: str, what: str) -> _Node:
    """Parse into a bounded element tree. DOCTYPE/ENTITY are refused, prefixes dropped."""
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ManifestError(f"{what}: DOCTYPE/ENTITY declarations are not accepted", "doctype")
    parser = expat.ParserCreate()
    parser.buffer_text = True
    stack: list = []
    state = {"root": None, "count": 0}

    def forbid(*_args: Any) -> None:
        raise ManifestError(f"{what}: DOCTYPE/ENTITY declarations are not accepted", "doctype")

    def start(tag: str, attrs: dict) -> None:
        if len(stack) >= MAX_DEPTH:
            raise ManifestError(f"{what}: nesting is deeper than {MAX_DEPTH} levels", "limit")
        state["count"] += 1
        if state["count"] > MAX_XML_NODES:
            raise ManifestError(f"{what}: more than {MAX_XML_NODES} elements", "limit")
        if len(attrs) > MAX_XML_ATTRS:
            raise ManifestError(f"{what}: an element has more than {MAX_XML_ATTRS} attributes",
                                "limit")
        node = _Node(tag.rsplit(":", 1)[-1], {k.rsplit(":", 1)[-1].lower(): v
                                              for k, v in attrs.items()},
                     parser.CurrentLineNumber)
        if stack:
            stack[-1].children.append(node)
        else:
            state["root"] = node
        stack.append(node)

    def end(_tag: str) -> None:
        stack.pop()

    def chars(data: str) -> None:
        if not stack:
            return
        node = stack[-1]
        if node.size < MAX_LINE_CHARS:
            node.parts.append(data[:MAX_LINE_CHARS])
            node.size += len(data)
            node.clipped = node.clipped or len(data) > MAX_LINE_CHARS
        elif data.strip():
            node.clipped = True

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    parser.StartDoctypeDeclHandler = forbid
    parser.EntityDeclHandler = forbid
    parser.UnparsedEntityDeclHandler = forbid
    parser.NotationDeclHandler = forbid
    parser.ExternalEntityRefHandler = forbid
    try:
        parser.Parse(text, True)
    except ManifestError:
        raise
    except expat.ExpatError as exc:
        reason = expat.ErrorString(exc.code) if isinstance(exc.code, int) else "syntax error"
        raise ManifestError(f"{what}: not well-formed XML ({reason} at line {exc.lineno})",
                            "malformed") from None
    except (UnicodeError, ValueError, RecursionError, MemoryError):
        raise ManifestError(f"{what}: text cannot be parsed as XML", "malformed") from None
    root = state["root"]
    if root is None:
        raise ManifestError(f"{what}: no root element", "malformed")
    return root


def _walk(root: _Node) -> Iterator[tuple]:
    """(node, tuple of ancestor tags), document order, without recursion."""
    stack: list = [(root, ())]
    while stack:
        node, path = stack.pop()
        yield node, path
        below = path + (node.tag,)
        for child in reversed(node.children):
            stack.append((child, below))


_MAVEN_PROP = re.compile(r"\$\{([A-Za-z0-9_.\-]{1,120})\}")
_MSBUILD_PROP = re.compile(r"\$\(([A-Za-z0-9_.\-]{1,120})\)")
_CONCRETE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,100}$")


def _property_value(text: str) -> str:
    """Bounded and normalised once, because a property is substituted many times."""
    return _clip(_cut(text, MAX_SPEC_CHARS), MAX_SPEC_CHARS)


def _substitute(value: str, props: dict, pattern: "re.Pattern", fold: bool = False) -> str:
    """One substitution pass, bounded; unknown properties stay as written."""
    if "$" not in value:
        return value

    def repl(match: "re.Match") -> str:
        key = match.group(1).lower() if fold else match.group(1)
        return props.get(key, match.group(0))

    return _cut(pattern.sub(repl, value), MAX_SPEC_CHARS)


def _resolve_properties(props: dict, pattern: "re.Pattern", fold: bool = False) -> None:
    """Expand properties that refer to other properties, a few rounds deep, in place.

    Done once per file so that a value is interpolated in a single pass: nested
    references cannot multiply the work per dependency.
    """
    for _round in range(4):
        changed = False
        for key in list(props):
            value = props[key]
            if "$" in value:
                replaced = _substitute(value, props, pattern, fold)
                if replaced != value:
                    props[key] = replaced
                    changed = True
        if not changed:
            break


def _interpolate(value: str, props: dict, pattern: "re.Pattern", fold: bool = False) -> str:
    """Substitute known (already expanded) properties; unknown ones stay as written."""
    return _substitute(_cut(value, MAX_SPEC_CHARS), props, pattern, fold)


def _maven_resolved(version: str) -> str:
    if _CONCRETE_VERSION.match(version) and version.upper() not in ("LATEST", "RELEASE"):
        return version
    return ""


def _parse_pom(b: _Builder) -> None:
    root = _parse_xml(b.text, "pom.xml")
    if root.tag != "project":
        raise ManifestError("pom.xml: root element is not <project>", "unexpected-root")
    parent = root.child("parent")
    props: dict = {}
    for node, path in _walk(root):
        if node.tag == "properties" and path and path[-1] in ("project", "profile"):
            for item in node.children[:MAX_PROPERTIES]:
                if len(props) >= MAX_PROPERTIES:
                    break
                props.setdefault(item.tag, _property_value(item.text))
    group = root.value("groupId") or (parent.value("groupId") if parent else "")
    version = root.value("version") or (parent.value("version") if parent else "")
    builtin = {"project.groupId": group, "project.version": version, "pom.groupId": group,
               "pom.version": version, "version": version, "groupId": group,
               "project.artifactId": root.value("artifactId")}
    if parent is not None:
        builtin["project.parent.version"] = parent.value("version")
        builtin["project.parent.groupId"] = parent.value("groupId")
    for key, value in builtin.items():
        if value:
            props.setdefault(key, _property_value(value))
    _resolve_properties(props, _MAVEN_PROP)

    def resolve(value: str) -> str:
        return _interpolate(value, props, _MAVEN_PROP)

    b.name = f"{resolve(group)}:{resolve(root.value('artifactId'))}".strip(":")
    b.version = resolve(version)
    b.default_registry = True
    managed: dict = {}
    for node, path in _walk(root):
        if node.tag == "dependency" and "dependencyManagement" in path:
            key = f"{resolve(node.value('groupId'))}:{resolve(node.value('artifactId'))}"
            managed.setdefault(key, node.value("version"))
    if parent is not None and parent.value("artifactId"):
        b.dep(f"{resolve(parent.value('groupId'))}:{resolve(parent.value('artifactId'))}",
              spec=resolve(parent.value("version")),
              resolved=_maven_resolved(resolve(parent.value("version"))),
              line=parent.line, direct=True)
    unresolved = 0
    for node, path in _walk(root):
        if node.tag == "dependency" and path and path[-1] == "dependencies":
            scope_text = resolve(node.value("scope")).lower()
            if "dependencyManagement" in path and scope_text != "import":
                continue
            artifact = resolve(node.value("artifactId"))
            group_id = resolve(node.value("groupId"))
            if not artifact or not group_id:
                b.skipped += 1
                continue
            name = f"{group_id}:{artifact}"
            spec = resolve(node.value("version") or managed.get(name, ""))
            unresolved += "${" in spec
            if "plugin" in path or scope_text == "test":
                scope = "dev"
            elif resolve(node.value("optional")).lower() == "true":
                scope = "optional"
            elif scope_text == "provided":
                scope = "peer"
            else:
                scope = "runtime"
            system_path = resolve(node.value("systemPath"))
            source: Optional[str] = None
            if scope_text == "system" and system_path:
                source = system_path if _is_path(system_path) else "file:" + system_path
            b.dep(name, spec=spec, resolved=_maven_resolved(spec), scope=scope, source=source,
                  line=node.line, direct=True)
        elif node.tag == "plugin" and path and path[-1] == "plugins":
            artifact = resolve(node.value("artifactId"))
            if not artifact:
                continue
            group_id = resolve(node.value("groupId")) or "org.apache.maven.plugins"
            spec = resolve(node.value("version"))
            unresolved += "${" in spec
            b.dep(f"{group_id}:{artifact}", spec=spec, resolved=_maven_resolved(spec),
                  scope="dev", line=node.line, direct=True)
        elif node.tag in ("repository", "pluginRepository", "snapshotRepository"):
            url = resolve(node.value("url"))
            if not url:
                continue
            repo_id = resolve(node.value("id"))
            if "distributionManagement" in path:
                kind = "publish"
            elif node.tag == "pluginRepository":
                kind = "plugin-repository"
            else:
                kind = "repository"
                if repo_id == "central":
                    b.default_registry = _is_public_host(_url_parts(url)[1])
            b.registry(url, kind, name=repo_id, line=node.line)
    if unresolved:
        b.note(f"{unresolved} versions use properties that are not defined in this file")


def _parse_packages_config(b: _Builder) -> None:
    root = _parse_xml(b.text, "packages.config")
    if root.tag != "packages":
        raise ManifestError("packages.config: root element is not <packages>", "unexpected-root")
    for node in root.children[:MAX_DEPENDENCIES]:
        if node.tag != "package":
            continue
        name, version = node.attrs.get("id", ""), node.attrs.get("version", "")
        scope = "dev" if node.attrs.get("developmentdependency", "").lower() == "true" else "runtime"
        b.dep(name, spec=node.attrs.get("allowedversions", "") or version,
              resolved=_maven_resolved(version), scope=scope, line=node.line)


def _parse_csproj(b: _Builder) -> None:
    root = _parse_xml(b.text, "csproj")
    if root.tag != "Project":
        raise ManifestError("csproj: root element is not <Project>", "unexpected-root")
    props: dict = {}
    central: dict = {}
    for node, path in _walk(root):
        if path and path[-1] == "PropertyGroup" and not node.children:
            if len(props) < MAX_PROPERTIES:
                props.setdefault(node.tag.lower(), _property_value(node.text))
        elif node.tag == "PackageVersion":
            central.setdefault(node.attrs.get("include", "").lower(),
                               node.attrs.get("version", "") or node.value("Version"))

    _resolve_properties(props, _MSBUILD_PROP, fold=True)

    def resolve(value: str) -> str:
        return _interpolate(value, props, _MSBUILD_PROP, fold=True)

    unresolved = 0
    references = 0
    for node, path in _walk(root):
        if node.tag in ("PackageReference", "DotNetCliToolReference", "GlobalPackageReference"):
            references += 1
            name = resolve(node.attrs.get("include", "") or node.attrs.get("update", ""))
            if not name:
                b.skipped += 1
                continue
            spec = resolve(node.attrs.get("version", "") or node.value("Version")
                           or node.attrs.get("versionoverride", "")
                           or central.get(name.lower(), ""))
            unresolved += "$(" in spec
            private = (node.attrs.get("privateassets", "") or node.value("PrivateAssets")).lower()
            scope = "dev" if "all" in private or node.tag != "PackageReference" else "runtime"
            b.dep(name, spec=spec, resolved="" if "*" in spec else _maven_resolved(spec),
                  scope=scope, line=node.line, direct=True)
        elif node.tag == "Reference" and node.value("HintPath"):
            hint = resolve(node.value("HintPath"))
            b.dep(node.attrs.get("include", "").split(",", 1)[0],
                  source=hint if _is_path(hint) else "file:" + hint, line=node.line, direct=True)
        elif node.tag == "ProjectReference" and node.attrs.get("include"):
            ref = resolve(node.attrs["include"])
            tail = re.split(r"[/\\]", ref)[-1][:200]
            b.dep(tail.rsplit(".", 1)[0] or tail, source=ref if _is_path(ref) else "file:" + ref,
                  line=node.line, direct=True)
        elif node.tag in ("RestoreSources", "RestoreAdditionalProjectSources"):
            for url in resolve(node.text).split(";")[:32]:
                if url.strip() and "$(" not in url:
                    b.registry(url.strip(), "source", line=node.line)
    if not references:
        # Central package management file (Directory.Packages.props): versions only.
        for node, _path in _walk(root):
            if node.tag == "PackageVersion" and node.attrs.get("include"):
                spec = resolve(node.attrs.get("version", "") or node.value("Version"))
                unresolved += "$(" in spec
                b.dep(resolve(node.attrs["include"]), spec=spec,
                      resolved="" if "*" in spec else _maven_resolved(spec), line=node.line)
    if unresolved:
        b.note(f"{unresolved} versions use properties that are not defined in this file")


# --- Gradle -----------------------------------------------------------------

_GRADLE_CONFIG = re.compile(r"(?i)^(?:[a-z][a-z0-9_]{0,60}?)?(implementation|api|compile|compileonly"
                            r"|runtimeonly|runtime|classpath|kapt|ksp|annotationprocessor"
                            r"|provided|desugaring|lintchecks|detektplugins)$")
_GRADLE_HEAD = re.compile(r"^\s{0,200}([A-Za-z][A-Za-z0-9_]{1,80})\s{0,8}\(?\s{0,8}(.{0,3000})")
_GRADLE_COORD = re.compile(
    r"""^(?:(?:enforcedPlatform|platform)\s{0,4}\(\s{0,4})?["']([^"'\s:]{1,200}):([^"'\s:]{1,200})"""
    r"""(?::([^"'\s:@]{1,200}))?(?:[:@][^"'\s]{0,100})?["']""")
_GRADLE_MAP = re.compile(
    r"""^group\s{0,4}[:=]\s{0,4}["']([^"']{1,200})["']\s{0,4},\s{0,4}name\s{0,4}[:=]\s{0,4}"""
    r"""["']([^"']{1,200})["'](?:\s{0,4},\s{0,4}version\s{0,4}[:=]\s{0,4}["']([^"']{1,200})["'])?""")
_GRADLE_PROJECT = re.compile(r"""^project\s{0,4}\(\s{0,4}(?:path\s{0,4}[:=]\s{0,4})?["']([^"']{1,200})["']""")
_GRADLE_FILES = re.compile(r"""^(files|fileTree)\s{0,4}\(\s{0,4}(?:(?:mapOf\s{0,4}\(\s{0,4})?["']?dir["']?"""
                           r"""\s{0,4}(?:[:=]|to)\s{0,4})?["']([^"']{1,300})["']""")
_GRADLE_VAR = re.compile(r"""^\s{0,200}(?:def\s{1,4}|val\s{1,4}|var\s{1,4}|ext\.)?([A-Za-z_][A-Za-z0-9_]{0,80})"""
                         r"""\s{0,4}=\s{0,4}["']([^"'$]{1,100})["']\s{0,4};?\s{0,4}$""")
_GRADLE_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]{0,80})\}?")
_GRADLE_URL = re.compile(r"""(?:url|uri|maven|setUrl)\s{0,4}[=(]?\s{0,4}(?:uri\s{0,4}\(\s{0,4})?"""
                         r"""["']((?:https?|s3|gcs|file)://[^"'\s]{1,1000})["']""")
_GRADLE_SHORTCUTS = {
    "mavenCentral()": ("https://repo.maven.apache.org/maven2/", "mavenCentral"),
    "google()": ("https://maven.google.com/", "google"),
    "jcenter()": ("https://jcenter.bintray.com/", "jcenter"),
    "gradlePluginPortal()": ("https://plugins.gradle.org/m2/", "gradlePluginPortal"),
}


def _gradle_scope(config: str) -> str:
    low = config.lower()
    if "test" in low or low.endswith(("classpath", "kapt", "ksp", "annotationprocessor",
                                      "lintchecks", "detektplugins")):
        return "dev"
    if low.endswith(("compileonly", "provided")):
        return "peer"
    return "runtime"


def _parse_gradle(b: _Builder) -> None:
    variables: dict = {}
    for line in b.lines:
        if "=" in line:
            assigned = _GRADLE_VAR.match(line)
            if assigned:
                variables.setdefault(assigned.group(1), assigned.group(2))

    def resolve(version: str) -> str:
        if "$" not in version:
            return version
        return _GRADLE_REF.sub(lambda m: variables.get(m.group(1), m.group(0)), version)

    catalog = 0
    for number, line in enumerate(b.lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "*", "/*")):
            continue
        for shortcut, (url, label) in _GRADLE_SHORTCUTS.items():
            if shortcut in stripped:
                b.registry(url, "repository", name=label, line=number)
        if "mavenLocal()" in stripped:
            b.flag("maven-local")
        if "llowInsecureProtocol" in stripped and "true" in stripped:
            b.flag("allow-insecure-protocol")
        if "://" in stripped:
            for found in list(_GRADLE_URL.finditer(stripped))[:8]:
                b.registry(found.group(1), "repository", line=number)
        head = _GRADLE_HEAD.match(line)
        if not head or not _GRADLE_CONFIG.match(head.group(1)):
            continue
        config, rest = head.group(1), head.group(2)
        scope = _gradle_scope(config)
        coord = _GRADLE_COORD.match(rest) or _GRADLE_MAP.match(rest)
        if coord:
            version = resolve(coord.group(3) or "")
            b.dep(f"{coord.group(1)}:{coord.group(2)}", spec=version,
                  resolved="" if "$" in version or "+" in version else _maven_resolved(version),
                  scope=scope, line=number, direct=True)
            continue
        project = _GRADLE_PROJECT.match(rest)
        if project:
            b.dep(project.group(1), scope=scope, source="project:" + project.group(1),
                  line=number, direct=True)
            continue
        files = _GRADLE_FILES.match(rest)
        if files:
            path = files.group(2)
            b.dep(re.split(r"[/\\]", path.rstrip("/\\"))[-1] or path, scope=scope,
                  source=path if _is_path(path) else "file:" + path, line=number, direct=True)
            continue
        if rest.startswith(("libs.", "deps.", "Libs.", "Deps.")):
            catalog += 1
    if catalog:
        b.note(f"{catalog} dependencies use a version catalog or constants and were not resolved")
    if any(_is_public_host(r.host) for r in b.registries):
        b.default_registry = True


# --- RubyGems ---------------------------------------------------------------

_GEM_SPEC = re.compile(r"^ {4}([A-Za-z0-9][A-Za-z0-9._\-]{0,213}) \(([^()\s]{1,100})\)$")
_GEM_DECLARED = re.compile(r"^ {2}([A-Za-z0-9][A-Za-z0-9._\-]{0,213})(?: \(([^()]{1,200})\))?(!?)$")
_GEM_CHECKSUM = re.compile(r"^ {2}([A-Za-z0-9][A-Za-z0-9._\-]{0,213}) \(([^()\s]{1,100})\) (\S{1,200})$")
_GEM_SECTIONS = ("GEM", "GIT", "PATH", "PLUGIN SOURCE")


def _parse_gemfile_lock(b: _Builder) -> None:
    section = ""
    block: dict = {}
    specs: list = []            # (name, version, source, line, from GEM section)
    declared: dict = {}
    checksums: dict = {}
    has_checksums = False
    for number, line in enumerate(b.lines, 1):
        if not line.strip():
            continue
        if not line.startswith(" "):
            section = line.strip()
            block = {"remotes": []}
            has_checksums = has_checksums or section == "CHECKSUMS"
            continue
        if section in _GEM_SECTIONS:
            spec = _GEM_SPEC.match(line)
            if spec:
                remote = block["remotes"][0] if block["remotes"] else ""
                if section == "GIT":
                    source = ("" if _is_git(remote) else "git+") + remote
                    if block.get("revision"):
                        source += "#" + block["revision"]
                elif section == "PATH":
                    source = remote if _is_path(remote) else "file:" + remote
                else:
                    # With several remotes the lock does not say which one serves a gem.
                    source = remote if len(block["remotes"]) == 1 else ""
                specs.append((spec.group(1), spec.group(2), source or None, number,
                              section == "GEM"))
                continue
            key, sep, value = line.strip().partition(":")
            if not sep or line.startswith("     "):
                continue
            value = value.strip()
            if key == "remote" and value:
                block["remotes"].append(value)
                if section == "GEM":
                    b.registry(value, "remote", line=number)
                    if len(block["remotes"]) > 1:
                        b.flag("gem-multiple-remotes")
            elif key in ("revision", "branch", "tag", "ref"):
                block.setdefault(key, value)
        elif section == "DEPENDENCIES":
            item = _GEM_DECLARED.match(line)
            if item:
                declared.setdefault(item.group(1), item.group(2) or "")
            else:
                b.skipped += 1
        elif section == "CHECKSUMS":
            item = _GEM_CHECKSUM.match(line)
            if item:
                checksums[(item.group(1), item.group(2))] = item.group(3)
        elif section == "BUNDLED WITH":
            b.format_version = line.strip()
    for name, version, source, number, from_gem in specs:
        integrity = checksums.get((name, version), "")
        if has_checksums and from_gem:
            b.expect_integrity(f"{name}@{version}", integrity)
        b.dep(name, spec=declared.get(name, ""), resolved=version, source=source,
              integrity=integrity, line=number, direct=name in declared)
    b.declared.extend(_s(name, MAX_NAME_CHARS) for name in declared)


# --- Composer ---------------------------------------------------------------

_COMPOSER_VCS_TYPES = frozenset({"vcs", "git", "github", "gitlab", "bitbucket", "git-bitbucket",
                                 "hg", "svn", "fossil", "perforce"})
_COMPOSER_AUTH_KEYS = ("http-basic", "bearer", "github-oauth", "gitlab-oauth", "gitlab-token",
                       "bitbucket-oauth")


def _composer_auth(b: _Builder, config: dict) -> None:
    """Credentials sometimes placed in composer.json ``config`` instead of auth.json."""
    for key in _COMPOSER_AUTH_KEYS:
        for host, value in _items(config.get(key)):
            values = [value] if isinstance(value, str) else [
                v for k, v in _items(value) if k.lower() != "username" and isinstance(v, str)]
            for item in values[:4]:
                if item and not _ENV_REF.match(item):
                    b.secret("config-credential",
                             f"config.{key}.{_s(host, 80)}: {redact(item)}")


def _parse_composer_json(b: _Builder) -> None:
    data = _load_json(b.text, "composer.json")
    index = b.index()
    b.name = _txt(data.get("name"))
    b.version = _txt(data.get("version"))
    b.default_registry = True
    for section, scope in (("require", "runtime"), ("require-dev", "dev")):
        start = index.find(section)
        for name, value in _items(data.get(section)):
            if _COMPOSER_PLATFORM.match(name.lower()):
                continue
            spec = _txt(value).strip()
            exact = re.match(r"^v?\d{1,9}(?:\.\d{1,9}){1,3}(?:-[A-Za-z0-9.]{1,40})?$", spec)
            b.dep(name, spec=spec, resolved=spec if exact else "", scope=scope,
                  line=index.find(name, start), direct=True)
    repos = data.get("repositories")
    pairs = list(_items(repos)) if isinstance(repos, dict) else [
        ("", item) for item in _l(repos)[:MAX_REGISTRIES]]
    for key, repo in pairs:
        if repo is False and key in ("packagist", "packagist.org"):
            b.default_registry = False
            b.flag("packagist-disabled")
            continue
        repo = _d(repo)
        if repo.get("packagist.org") is False or repo.get("packagist") is False:
            b.default_registry = False
            b.flag("packagist-disabled")
            continue
        kind, url = _txt(repo.get("type")).lower(), _txt(repo.get("url"))
        if kind == "path":
            b.registry(url if _is_path(url) else "file:" + url, "path-repository", name=key)
        elif kind in _COMPOSER_VCS_TYPES:
            b.registry(url, "vcs-repository", name=key, line=index.find("url"))
        elif url:
            b.registry(url, "repository", name=key, line=index.find("url"))
    scripts = _d(data.get("scripts"))
    for key in _COMPOSER_INSTALL_SCRIPTS:
        value = scripts.get(key)
        if isinstance(value, list):
            value = "; ".join(_txt(item) for item in value[:8])
        if isinstance(value, str) and value:
            b.script(key, value, index.find(key, index.find("scripts")))
    config = _d(data.get("config"))
    if config.get("secure-http") is False:
        b.flag("secure-http-disabled")
    _composer_auth(b, config)


def _parse_composer_lock(b: _Builder) -> None:
    data = _load_json(b.text, "composer.lock")
    index = b.index()
    b.format_version = _txt(data.get("plugin-api-version"))
    if "content-hash" not in data and "hash" in data:
        b.flag("composer-legacy-hash")
    for section, scope in (("packages", "runtime"), ("packages-dev", "dev")):
        for value in _l(data.get(section))[:MAX_DEPENDENCIES]:
            entry = _d(value)
            name, version = _txt(entry.get("name")), _txt(entry.get("version"))
            dist, origin = _d(entry.get("dist")), _d(entry.get("source"))
            url = _txt(dist.get("url"))
            source: Optional[str] = None
            if _txt(dist.get("type")) == "path":
                source = url if _is_path(url) else "file:" + url
            elif url:
                source = url
            elif _txt(origin.get("url")):
                git = _txt(origin.get("url"))
                source = ("" if _is_git(git) else "git+") + git
            b.dep(name, spec=version, resolved=version, scope=scope, source=source,
                  integrity=_txt(dist.get("shasum")), line=index.named(name))


# --- Cargo ------------------------------------------------------------------

_CARGO_EXACT = re.compile(r"^=\s{0,4}\d[0-9A-Za-z.+\-]{0,100}$")
_CARGO_PUBLIC_SOURCES = ("registry+https://github.com/rust-lang/crates.io-index",
                         "sparse+https://index.crates.io")


def _cargo_exact(spec: str) -> str:
    spec = spec.strip()
    return spec[1:].strip() if _CARGO_EXACT.match(spec) else ""


def _cargo_dependency(b: _Builder, name: str, value: Any, scope: str, line: int) -> None:
    if isinstance(value, str):
        b.dep(name, spec=value, resolved=_cargo_exact(value), scope=scope, line=line,
              direct=True)
        return
    entry = _d(value)
    spec = _txt(entry.get("version"))
    real = _txt(entry.get("package")) or name
    source: Optional[str] = None
    git, path = _txt(entry.get("git")), _txt(entry.get("path"))
    if git:
        source = ("" if _is_git(git) else "git+") + git
        if _txt(entry.get("rev")):
            source += "#" + _txt(entry.get("rev"))
        elif _txt(entry.get("tag")) or _txt(entry.get("branch")):
            source += "?ref=" + (_txt(entry.get("tag")) or _txt(entry.get("branch")))
    elif path:
        source = path if _is_path(path) else "./" + path
    elif _txt(entry.get("registry-index")):
        source = _txt(entry.get("registry-index"))
        b.registry(source, "source", line=line)
    elif _txt(entry.get("registry")):
        source = "registry:" + _txt(entry.get("registry"))
        b.registry("", "named-registry", name=_txt(entry.get("registry")), line=line)
    if entry.get("workspace") is True and not spec:
        spec = "workspace"
    own_scope = "optional" if entry.get("optional") is True and scope == "runtime" else scope
    b.dep(real, spec=spec, resolved=_cargo_exact(spec), scope=own_scope, source=source,
          line=line, direct=True)


def _parse_cargo_toml(b: _Builder) -> None:
    data = _load_toml(b.text, "Cargo.toml")
    index = b.index()
    package = _d(data.get("package"))
    b.name = _txt(package.get("name"))
    b.version = _txt(package.get("version"))
    b.default_registry = True
    tables = [data, _d(data.get("workspace"))]
    tables.extend(_d(value) for _key, value in list(_items(data.get("target")))[:256])
    for table in tables:
        for section, scope in (("dependencies", "runtime"), ("dev-dependencies", "dev"),
                               ("build-dependencies", "dev")):
            for name, value in _items(table.get(section)):
                _cargo_dependency(b, name, value, scope, index.find(name))
    patches = list(_items(data.get("replace")))
    for _registry, body in _items(data.get("patch")):
        patches.extend(_items(body))
    for name, value in patches[:MAX_DIRECTIVES]:
        entry = _d(value)
        target = _txt(entry.get("git")) or _txt(entry.get("path")) or _txt(entry.get("version"))
        b.directive("patch", name, target, index.find(name))


def _parse_cargo_lock(b: _Builder) -> None:
    data = _load_toml(b.text, "Cargo.lock")
    headers = _package_header_lines(b.lines)
    b.format_version = _txt(data.get("version")) or "1"
    old_sums = {}
    for key, value in _items(data.get("metadata")):
        parts = key.split(" ")
        if len(parts) >= 3 and parts[0] == "checksum" and isinstance(value, str):
            old_sums[(parts[1], parts[2])] = value
    packages = [_d(value) for value in _l(data.get("package"))[:MAX_DEPENDENCIES]]
    wanted: set = set()
    for entry in packages:
        if not _txt(entry.get("source")):
            for item in _l(entry.get("dependencies"))[:2000]:
                if isinstance(item, str):
                    wanted.add(item.split(" ", 1)[0])
    seen_default = False
    local = 0
    for position, entry in enumerate(packages):
        name, version = _txt(entry.get("name")), _txt(entry.get("version"))
        source = _txt(entry.get("source"))
        if not source:
            # The project's own crates (workspace members), not dependencies.
            local += 1
            b.name = b.name or name
            continue
        integrity = _txt(entry.get("checksum")) or old_sums.get((name, version), "")
        if source.startswith(("registry+", "sparse+")):
            b.expect_integrity(f"{name}@{version}", integrity)
            if source.startswith(_CARGO_PUBLIC_SOURCES):
                seen_default = True
            else:
                b.registry(source.split("+", 1)[1], "source")
        b.dep(name, spec="", resolved=version, source=source, integrity=integrity,
              line=headers[position] if position < len(headers) else 0,
              direct=(name in wanted) if local or wanted else None)
    if local:
        b.note(f"{local} local workspace packages were not listed as dependencies")
    if seen_default:
        b.default_registry = True


# --- detection and dispatch -------------------------------------------------

_PARSERS = {
    "package.json": _parse_package_json,
    "package-lock.json": _parse_package_lock,
    "yarn.lock": _parse_yarn_lock,
    "pnpm-lock.yaml": _parse_pnpm_lock,
    ".npmrc": _parse_npmrc,
    "requirements.txt": _parse_requirements,
    "Pipfile.lock": _parse_pipfile_lock,
    "pyproject.toml": _parse_pyproject,
    "poetry.lock": _parse_poetry_lock,
    "go.mod": _parse_go_mod,
    "pom.xml": _parse_pom,
    "build.gradle": _parse_gradle,
    "Gemfile.lock": _parse_gemfile_lock,
    "composer.json": _parse_composer_json,
    "composer.lock": _parse_composer_lock,
    "Cargo.toml": _parse_cargo_toml,
    "Cargo.lock": _parse_cargo_lock,
    "packages.config": _parse_packages_config,
    "csproj": _parse_csproj,
}

_FILENAMES = {
    "package.json": "package.json",
    "package-lock.json": "package-lock.json",
    "npm-shrinkwrap.json": "package-lock.json",
    "yarn.lock": "yarn.lock",
    "pnpm-lock.yaml": "pnpm-lock.yaml",
    "pnpm-lock.yml": "pnpm-lock.yaml",
    ".npmrc": ".npmrc",
    "npmrc": ".npmrc",
    "pipfile.lock": "Pipfile.lock",
    "pyproject.toml": "pyproject.toml",
    "poetry.lock": "poetry.lock",
    "go.mod": "go.mod",
    "pom.xml": "pom.xml",
    "build.gradle": "build.gradle",
    "build.gradle.kts": "build.gradle",
    "gemfile.lock": "Gemfile.lock",
    "gems.locked": "Gemfile.lock",
    "composer.json": "composer.json",
    "composer.lock": "composer.lock",
    "cargo.toml": "Cargo.toml",
    "cargo.lock": "Cargo.lock",
    "packages.config": "packages.config",
    "directory.packages.props": "csproj",
}
_SNIFF_GO = re.compile(r"(?m)^module[ \t]{1,8}\S")
_SNIFF_GEM = re.compile(r"(?m)^(?:GEM|DEPENDENCIES|BUNDLED WITH)[ \t]{0,4}\r?$")
_SNIFF_PNPM = re.compile(r"(?m)^lockfileVersion:")
_SNIFF_PYPROJECT = re.compile(r"(?m)^\[(?:project|build-system|tool\.poetry|tool\.[a-z]{1,30})[\].]")
_SNIFF_CARGO = re.compile(r"(?m)^\[(?:package|workspace|dependencies|dev-dependencies)\]")
_SNIFF_GRADLE = re.compile(r"(?m)^[ \t]{0,40}(?:dependencies|repositories|buildscript)[ \t]{0,4}\{")
_SNIFF_NPMRC = re.compile(r"(?m)^(?:@[^:\s=]{1,100}:)?registry[ \t]{0,4}=|:_authToken[ \t]{0,4}=")


def _basename(filename: Any) -> str:
    text = str(filename or "")[:2048]
    for stop in "?#":
        text = text.split(stop, 1)[0]
    return text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _detect_by_name(filename: Any) -> Optional[str]:
    base = _basename(filename).lower()
    if not base:
        return None
    if base in _FILENAMES:
        return _FILENAMES[base]
    if base.endswith((".csproj", ".fsproj", ".vbproj")):
        return "csproj"
    if base.endswith(".pom"):
        return "pom.xml"
    if base.endswith((".gradle", ".gradle.kts")):
        return "build.gradle"
    if base.endswith((".txt", ".in", ".pip")):
        folder = str(filename or "")[:2048].replace("\\", "/").rsplit("/", 2)
        if ("requirement" in base or "constraint" in base
                or (len(folder) >= 2 and folder[-2].lower() == "requirements")):
            return "requirements.txt"
    return None


def _sniff(text: str) -> Optional[str]:
    head = text[:SNIFF_CHARS].lstrip("\ufeff \t\r\n")
    if head.startswith("{"):
        if '"lockfileVersion"' in head:
            return "package-lock.json"
        if '"_meta"' in head and ('"pipfile-spec"' in head or '"sources"' in head):
            return "Pipfile.lock"
        if '"content-hash"' in head or '"packages-dev"' in head:
            return "composer.lock"
        if '"require"' in head or '"require-dev"' in head or '"autoload"' in head:
            return "composer.json"
        if any(key in head for key in ('"dependencies"', '"devDependencies"',
                                       '"peerDependencies"', '"scripts"')):
            return "package.json"
        return None
    if head.startswith("<"):
        if "<project" in head and ("maven.apache.org/POM" in head or "<modelVersion" in head
                                   or "<artifactId" in head):
            return "pom.xml"
        if "<packages" in head and "<package " in head:
            return "packages.config"
        if "<Project" in head and ("PackageReference" in head or "Sdk=" in head
                                   or "<PropertyGroup" in head or "PackageVersion" in head):
            return "csproj"
        return None
    if "# yarn lockfile v1" in head or "__metadata:" in head:
        return "yarn.lock"
    if _SNIFF_PNPM.search(head):
        return "pnpm-lock.yaml"
    if "[[package]]" in head:
        if "generated by Cargo" in head or 'source = "registry+' in head or "checksum = " in head:
            return "Cargo.lock"
        return "poetry.lock"
    if _SNIFF_GO.search(head):
        return "go.mod"
    if _SNIFF_GEM.search(head):
        return "Gemfile.lock"
    if _SNIFF_PYPROJECT.search(head):
        return "pyproject.toml"
    if _SNIFF_CARGO.search(head):
        return "Cargo.toml"
    if _SNIFF_GRADLE.search(head):
        return "build.gradle"
    if _SNIFF_NPMRC.search(head):
        return ".npmrc"
    return None


def _as_text(text: Any) -> str:
    if not isinstance(text, (str, bytes, bytearray)):
        raise ManifestError("manifest text must be str or bytes", "type")
    # Checked on the raw length too: decoding multi-byte text shortens it.
    if len(text) > MAX_MANIFEST_CHARS:
        raise ManifestError(f"manifest is larger than {MAX_MANIFEST_CHARS} characters", "too-large")
    value = bound(text, MAX_MANIFEST_CHARS)
    return value[1:] if value.startswith("\ufeff") else value


def detect_manifest(filename: Any, text: Any = "") -> Optional[str]:
    """Return the manifest kind (one of :data:`KINDS`) or ``None``.

    The file name decides when it is a well-known one (a URL or path is fine,
    only its last segment is looked at, nothing is opened). Otherwise the first
    64 KiB of ``text`` are sniffed. ``requirements.txt`` has no reliable content
    signature and is only recognised by name.
    """
    kind = _detect_by_name(filename)
    if kind or not isinstance(text, (str, bytes, bytearray)) or not text:
        return kind
    return _sniff(bound(text, SNIFF_CHARS))


def parse_manifest(text: Any, *, filename: str = "", kind: Optional[str] = None) -> Manifest:
    """Parse the text of one manifest or lock file.

    ``kind`` (one of :data:`KINDS`) overrides detection. Raises
    :class:`ManifestError` when the kind is unknown, the text is larger than
    :data:`MAX_MANIFEST_CHARS` (characters, or bytes for bytes input), or a
    structured format (JSON, TOML, XML) cannot be read; line based formats skip what they cannot read and say so in
    ``Manifest.notes``.
    """
    value = _as_text(text)
    if kind is None:
        kind = _detect_by_name(filename) or _sniff(value)
    if not isinstance(kind, str) or kind not in _PARSERS:
        raise ManifestError("manifest kind is unknown; pass kind= with one of KINDS", "unknown-kind")
    builder = _Builder(kind, filename, value)
    _PARSERS[kind](builder)
    builder.scan_secrets()
    return builder.build()


# --- version specification classes ------------------------------------------

_OPEN_UPPER = re.compile(r",\s{0,4}[)\]]")
_SINGLE_BRACKET = re.compile(r"^\[[^,\[\]()]{1,100}\]$")
_COMPOSER_EXACT = re.compile(r"^v?\d{1,9}(?:\.\d{1,9}){0,3}(?:-[a-z0-9.]{1,40})?(?:@[a-z]{1,12})?$")
_GEM_EXACT = re.compile(r"^=\s{0,4}\S{1,100}$")


def _only_lower_bound(spec: str) -> bool:
    return spec.startswith(">") and "<" not in spec and "|" not in spec and " - " not in spec


def _classify_npm(spec: str) -> str:
    spec = _npm_alias("", spec)[1]
    if _npm_source(spec):
        return "non-registry"
    if spec in ("", "*", "x", "X", "latest"):
        return "unbounded"
    if _NPM_EXACT.match(spec):
        return "pinned"
    if _DIST_TAG.match(spec) or _only_lower_bound(spec):
        return "unbounded"
    return "range"


def _classify_pypi(spec: str) -> str:
    if spec in ("", "*"):
        return "unbounded"
    if spec[0] in "^~" and not spec.startswith("~="):
        return "range"
    clauses = [c.strip() for c in spec.split(",")[:32] if c.strip()]
    if len(clauses) == 1 and "*" not in spec and (_REQ_EXACT.match(clauses[0])
                                                  or _poetry_exact(clauses[0])):
        return "pinned"
    if any(c.startswith(("<", "~=", "==")) for c in clauses):
        return "range"
    return "unbounded"


def _classify_maven(spec: str) -> str:
    if spec == "":
        return "managed"
    if "$" in spec:
        return "unresolved"
    upper = spec.upper()
    if (upper in ("LATEST", "RELEASE") or spec == "+" or spec.endswith(".+")
            or spec.startswith("latest.") or upper.endswith("-SNAPSHOT")):
        return "unbounded"
    if spec[0] in "[(":
        if _SINGLE_BRACKET.match(spec):
            return "pinned"
        return "unbounded" if _OPEN_UPPER.search(spec[:MAX_SPEC_CHARS]) else "range"
    return "pinned"


def _classify_nuget(spec: str) -> str:
    if spec == "":
        return "managed"
    if "$" in spec:
        return "unresolved"
    if spec.startswith("*"):
        return "unbounded"
    if "*" in spec:
        return "range"
    if spec[0] in "[(":
        return _classify_maven(spec)
    return "pinned"


def _classify_composer(spec: str) -> str:
    low = spec.lower()
    if low in ("", "*") or low.startswith("dev-") or low.endswith("-dev") or "@dev" in low:
        return "unbounded"
    if _COMPOSER_EXACT.match(low):
        return "pinned"
    return "unbounded" if _only_lower_bound(low) and "," not in low else "range"


def _classify_cargo(spec: str) -> str:
    if spec == "workspace":
        return "managed"
    if spec in ("", "*"):
        return "unbounded"
    if spec.startswith("=") and "," not in spec:
        return "pinned"
    return "unbounded" if _only_lower_bound(spec) and "," not in spec else "range"


def _classify_gem(spec: str) -> str:
    if spec == "":
        return "unbounded"
    if _GEM_EXACT.match(spec):
        return "pinned"
    return "unbounded" if _only_lower_bound(spec) and "," not in spec else "range"


_CLASSIFIERS = {
    "npm": _classify_npm, "pypi": _classify_pypi, "maven": _classify_maven,
    "nuget": _classify_nuget, "composer": _classify_composer, "cargo": _classify_cargo,
    "gem": _classify_gem, "golang": lambda spec: "pinned",
}


def classify_version_spec(spec: Any, ecosystem: str) -> str:
    """Classify a version specification as written in a manifest.

    Returns ``"pinned"``, ``"range"`` (bounded above), ``"unbounded"`` (no upper
    bound, a wildcard, a moving tag or snapshot), ``"managed"`` (no version here,
    it is managed elsewhere), ``"unresolved"`` (an unknown property), or
    ``"non-registry"`` (the specification is a URL, VCS reference or path).
    """
    classifier = _CLASSIFIERS.get(ecosystem) if isinstance(ecosystem, str) else None
    if classifier is None:
        raise ValueError(f"ecosystem must be one of {ECOSYSTEMS}")
    return classifier(str(spec or "")[:MAX_SPEC_CHARS].strip())


# --- analysis ---------------------------------------------------------------

_NAME_SPLIT = re.compile(r"[\-_./:@]")
_OLD_FORMATS = {
    "package-lock.json": "lockfileVersion 1 or none (npm 6 and earlier)",
    "Cargo.lock": "Cargo.lock format version 1",
    "poetry.lock": "poetry lock-version 1.x",
    "pnpm-lock.yaml": "pnpm lockfileVersion below 5",
    "Gemfile.lock": "written by Bundler 1.x",
    "composer.lock": "composer.lock with the legacy 'hash' field and no 'content-hash'",
    "Pipfile.lock": "pipfile-spec below 6",
}


def _label(dep: Dependency) -> str:
    version = dep.resolved_version or ("" if dep.source else dep.version_spec)
    return f"{dep.name}@{version}" if version else dep.name


def _location(manifest: Manifest, line: int = 0) -> str:
    base = manifest.filename or manifest.kind
    return f"{base}:{line}" if line else base


def _signal(manifest: Manifest, kind: str, title: str, severity: str, confidence: float,
            evidence: str = "", line: int = 0, detail: Optional[dict] = None,
            references: tuple = ()) -> Signal:
    return Signal(analyzer=ANALYZER, kind=kind, title=title, severity=severity,
                  confidence=confidence, evidence=evidence, location=_location(manifest, line),
                  detail=detail or {}, references=references)


def _listed(items: Iterable) -> dict:
    values = list(items)
    return {"count": len(values), "items": values[:MAX_ITEMS]}


def _leading_number(text: str) -> Optional[float]:
    match = re.match(r"^\D{0,8}(\d{1,6}(?:\.\d{1,6})?)", text)
    return float(match.group(1)) if match else None


def _is_old_format(manifest: Manifest) -> bool:
    kind, version = manifest.kind, manifest.format_version
    number = _leading_number(version)
    if kind == "package-lock.json":
        return version in ("", "1")
    if kind == "Cargo.lock":
        return version == "1"
    if kind == "poetry.lock":
        return version.startswith("1.")
    if kind == "pnpm-lock.yaml":
        return number is not None and number < 5
    if kind == "Gemfile.lock":
        return number is not None and number < 2
    if kind == "composer.lock":
        return "composer-legacy-hash" in manifest.flags
    if kind == "Pipfile.lock":
        return number is not None and number < 6
    return False


def _registry_source_host(dep: Dependency) -> str:
    """Host of a registry-style download URL, '' for git, path or absent sources."""
    source = dep.source or ""
    if not source or _is_path(source) or _is_git(source):
        return ""
    scheme, host = _url_parts(source)
    return host if scheme in ("http", "https") else ""


def _norm_name(name: str, ecosystem: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]{1,300}", "-", name[:MAX_NAME_CHARS]).lower()
    if ecosystem in ("npm", "composer", "nuget"):
        return name.lower()
    return name


def _private_looking(name: str, ecosystem: str, org_tokens: tuple, public_scopes: frozenset) -> str:
    """Reason a name looks private, or ''. A heuristic on the name only."""
    low = name.lower()
    parts = [p for p in _NAME_SPLIT.split(low[:MAX_NAME_CHARS]) if p]
    for token in org_tokens:
        if token in parts or low.lstrip("@").startswith(token):
            return f"contains the organisation token '{token}'"
    if ecosystem == "npm" and low.startswith("@") and "/" in low:
        scope = low[1:].split("/", 1)[0]
        if scope not in public_scopes:
            return f"npm scope @{scope} is not on the well-known public scope list"
    for token in parts:
        if token in _INTERNAL_NAME_TOKENS:
            return f"contains the internal-looking token '{token}'"
    return ""


def _index_view(manifest: Manifest) -> tuple:
    """(non-default index labels, public index seen, resolved host per dependency name)."""
    extra: list = []
    public_seen = False
    for registry in manifest.registries:
        if registry.kind in ("publish", "path-repository"):
            continue
        if registry.kind in ("named-registry", "vcs-repository"):
            extra.append(registry.name or registry.host or registry.url)
        elif registry.host and registry.scheme in ("http", "https"):
            if _is_public_host(registry.host):
                public_seen = True
            else:
                extra.append(registry.host)
    hosts: dict = {}
    for dep in manifest.dependencies:
        host = _registry_source_host(dep)
        if not host:
            continue
        hosts.setdefault(dep.name, host)
        if _is_public_host(host):
            public_seen = True
        else:
            extra.append(host)
    unique = sorted(set(e for e in extra if e))
    return unique, public_seen or manifest.default_registry is True, hosts


def _confusion_signals(manifest: Manifest, org_tokens: tuple, public_scopes: frozenset) -> list:
    extra, public_in_play, hosts = _index_view(manifest)
    candidates: dict = {}
    for dep in manifest.dependencies:
        if dep.name in candidates or (dep.source and (_is_path(dep.source) or _is_git(dep.source))):
            continue
        host = hosts.get(dep.name, "")
        if host and not _is_public_host(host):
            candidates[dep.name] = f"resolved from the non-default registry host {host}"
        elif host:
            continue
        elif dep.source and dep.source.startswith("registry:"):
            candidates[dep.name] = f"assigned to the named registry {dep.source[9:]}"
        else:
            reason = _private_looking(dep.name, dep.ecosystem, org_tokens, public_scopes)
            if reason:
                candidates[dep.name] = reason
    for registry in manifest.registries:
        if registry.kind == "scope-registry" and registry.name and not _is_public_host(registry.host):
            candidates.setdefault(registry.name + "/*",
                                  f"scope is mapped to the registry host {registry.host or '?'}")
    names = sorted(candidates)
    detail = {
        "candidates": [{"name": n, "reason": candidates[n]} for n in names[:MAX_ITEMS]],
        "candidate_count": len(names),
        "extra_indexes": extra[:MAX_ITEMS],
        "public_index_in_use": public_in_play,
        "caution": CONFUSION_CAUTION,
        "needs_owner_confirmation": True,
    }
    refs = (_REF_CICD, _REF_PIP_INDEX if manifest.ecosystem == "pypi" else (
        _REF_MAVEN_REPOS if manifest.ecosystem == "maven" else _REF_NPM_SCOPE))
    evidence = ", ".join(names[:6]) or ", ".join(extra[:4])
    if extra and public_in_play:
        title = ("Dependency-confusion review candidate: non-default package index in use "
                 "alongside the public one")
        title += (f" ({len(names)} candidate names)" if names
                  else " (no private-looking names matched)")
        return [_signal(manifest, "deps.confusion-candidate", title,
                        "medium" if names else "low", 0.4 if names else 0.3,
                        evidence, 0, detail, refs)]
    if names:
        where = ("only non-default package indexes are named in this file" if extra
                 else "registry configuration is not visible in this file")
        return [_signal(manifest, "deps.private-looking-names",
                        f"Private-looking package names observed ({len(names)}); {where}: "
                        "dependency-confusion review candidate", "info", 0.3, evidence, 0,
                        detail, refs)]
    return []


def _source_signals(manifest: Manifest) -> list:
    http, git, unpinned_git, paths = [], [], [], []
    for dep in manifest.dependencies:
        source = dep.source or ""
        if not source:
            continue
        if _is_plain_http(source):
            http.append(dep)
        if _is_git(source):
            git.append(dep)
            if not _COMMIT_REF.search(source[:MAX_URL_CHARS]):
                unpinned_git.append(dep)
        elif _is_path(source):
            paths.append(dep)
    out = []
    if http:
        out.append(_signal(
            manifest, "deps.source-http",
            f"{len(http)} dependencies name a plain-text source URL (http:// or git://)",
            "medium", 0.8, clip(f"{_label(http[0])} from {http[0].source}"), http[0].line,
            {"dependencies": _listed({"name": d.name, "source": d.source, "line": d.line}
                                     for d in http)}, (_REF_CICD,)))
    if git:
        out.append(_signal(
            manifest, "deps.source-git",
            f"{len(git)} dependencies name a git/VCS URL instead of a registry",
            "low", 0.8, clip(f"{_label(git[0])} from {git[0].source}"), git[0].line,
            {"dependencies": _listed({"name": d.name, "source": d.source, "line": d.line}
                                     for d in git),
             "not_pinned_to_commit": _listed(d.name for d in unpinned_git)}, (_REF_CICD,)))
    if paths:
        out.append(_signal(
            manifest, "deps.source-path",
            f"{len(paths)} dependencies are taken from a local path",
            "info", 0.8, clip(f"{paths[0].name} from {paths[0].source}"), paths[0].line,
            {"dependencies": _listed({"name": d.name, "source": d.source, "line": d.line}
                                     for d in paths)}))
    return out


def _registry_signals(manifest: Manifest) -> list:
    out = []
    plain = [r for r in manifest.registries if r.scheme == "http"]
    if plain:
        out.append(_signal(
            manifest, "deps.registry-http",
            f"{len(plain)} package index or repository URLs use plain http",
            "medium", 0.8, plain[0].url, plain[0].line,
            {"registries": _listed(r.to_dict() for r in plain)}, (_REF_PIP_SECURE,)))
    private: dict = {}
    for registry in manifest.registries:
        if (registry.scheme in ("http", "https") and registry.host
                and not _is_public_host(registry.host)):
            private.setdefault(registry.host, {"host": registry.host, "kind": registry.kind,
                                               "url": registry.url, "line": registry.line})
    for dep in manifest.dependencies:
        host = _registry_source_host(dep)
        if host and not _is_public_host(host) and len(private) < MAX_REGISTRIES:
            private.setdefault(host, {"host": host, "kind": "resolved-from", "url": "",
                                      "line": dep.line})
    if private:
        hosts = sorted(private)
        internal = [h for h in hosts if _is_internal_host(h)]
        out.append(_signal(
            manifest, "deps.private-registry",
            f"Non-public package registry host referenced ({len(hosts)})",
            "low", 0.6, ", ".join(hosts[:6]), private[hosts[0]]["line"],
            {"hosts": [private[h] for h in hosts[:MAX_ITEMS]], "host_count": len(hosts),
             "internal_looking_hosts": internal[:MAX_ITEMS]}))
    retired: dict = {}
    sources = [(r.host, r.line) for r in manifest.registries]
    sources.extend((_url_parts(d.source)[1], d.line) for d in manifest.dependencies if d.source)
    for host, line in sources:
        reason = _deprecated_reason(host) if host else ""
        if reason:
            retired.setdefault(host, {"host": host, "reason": reason, "line": line})
    if retired:
        hosts = sorted(retired)
        out.append(_signal(
            manifest, "deps.registry-deprecated",
            f"Retired or legacy registry host referenced ({len(hosts)})",
            "low", 0.6, f"{hosts[0]}: {retired[hosts[0]]['reason']}", retired[hosts[0]]["line"],
            {"hosts": [retired[h] for h in hosts[:MAX_ITEMS]],
             "note": "Check that the host still resolves to the intended service. "
                     "Do not register or claim anything."}))
    tls = [f for f in manifest.flags if f.startswith((
        "trusted-host:", "verify-ssl-disabled", "strict-ssl-disabled", "secure-http-disabled",
        "allow-insecure-protocol"))]
    if tls:
        out.append(_signal(
            manifest, "deps.tls-verification-disabled",
            "Transport security checks are relaxed for package downloads",
            "low", 0.7, ", ".join(tls[:4]), 0, {"flags": tls}, (_REF_PIP_SECURE,)))
    return out


def _secret_signals(manifest: Manifest) -> list:
    out = []
    env = [s for s in manifest.secrets if s.kind == "env-reference"]
    for secret in manifest.secrets:
        if secret.kind == "env-reference":
            continue
        out.append(_signal(
            manifest, "deps.embedded-credential",
            "Credential-shaped value observed in the file (" + secret.kind + ")",
            "high", 0.8, secret.redacted, secret.line,
            {"kind": secret.kind, "redacted": secret.redacted,
             "note": "Value is redacted. Report it to the program; do not use it."},
            (_REF_NPMRC,)))
    if env:
        out.append(_signal(
            manifest, "deps.credential-env-reference",
            f"{len(env)} credentials are referenced through environment variables",
            "info", 0.7, env[0].redacted, env[0].line,
            {"references": _listed(s.to_dict() for s in env)}))
    return out


def _range_signals(manifest: Manifest, has_lock: bool) -> list:
    if manifest.is_lock or manifest.kind in ("go.mod", ".npmrc"):
        return []
    unbounded, ranged = [], []
    for dep in manifest.dependencies:
        if dep.scope == "dev":
            continue
        source = dep.source or ""
        if source and (_is_path(source) or _is_git(source)
                       or source.startswith(("http://", "https://"))):
            continue
        cls = classify_version_spec(dep.version_spec, dep.ecosystem)
        if cls == "unbounded":
            unbounded.append(dep)
        elif cls == "range":
            ranged.append(dep)
    out = []
    note = ("A lock file was supplied; it decides what is installed where it is honoured."
            if has_lock else "No lock file was supplied with this manifest.")
    if unbounded:
        out.append(_signal(
            manifest, "deps.version-unbounded",
            f"{len(unbounded)} non-dev dependencies have no upper version bound or are unpinned",
            "info" if has_lock else "low", 0.7,
            ", ".join(f"{d.name} {d.version_spec or '(any)'}" for d in unbounded[:5]),
            unbounded[0].line,
            {"dependencies": _listed({"name": d.name, "version_spec": d.version_spec,
                                      "scope": d.scope, "line": d.line} for d in unbounded),
             "note": note}))
    if ranged:
        out.append(_signal(
            manifest, "deps.version-range",
            f"{len(ranged)} non-dev dependencies use a version range instead of an exact pin",
            "info", 0.7, ", ".join(f"{d.name} {d.version_spec}" for d in ranged[:5]),
            ranged[0].line,
            {"dependencies": _listed({"name": d.name, "version_spec": d.version_spec,
                                      "scope": d.scope, "line": d.line} for d in ranged),
             "note": note}))
    return out


def _lock_signals(manifest: Manifest, duplicate_threshold: int) -> list:
    out = []
    if manifest.integrity_missing:
        missing = manifest.integrity_missing
        what = "locked packages" if manifest.is_lock else "requirements in a hash-checked file"
        out.append(_signal(
            manifest, "deps.lock-integrity-missing",
            f"{len(missing)} of {manifest.integrity_checked} {what} have no integrity hash",
            "low", 0.7, ", ".join(missing[:5]), 0,
            {"packages": _listed(missing), "checked": manifest.integrity_checked},
            (_REF_NPM_LOCK if manifest.ecosystem == "npm" else _REF_PIP_SECURE,)))
    if manifest.is_lock and _is_old_format(manifest):
        out.append(_signal(
            manifest, "deps.lock-format-old",
            "Old lock-file format observed: " + _OLD_FORMATS[manifest.kind],
            "info", 0.7, f"format {manifest.format_version or '(not stated)'}", 0,
            {"format_version": manifest.format_version}))
    if manifest.is_lock and manifest.declared:
        present = {_norm_name(d.name, d.ecosystem) for d in manifest.dependencies}
        absent = sorted({n for n in manifest.declared
                         if _norm_name(n, manifest.ecosystem) not in present})
        if absent:
            out.append(_mismatch_signal(manifest, absent, "the same lock file"))
    if manifest.is_lock:
        versions: dict = {}
        for dep in manifest.dependencies:
            if dep.resolved_version:
                versions.setdefault(dep.name, set()).add(dep.resolved_version)
        many = sorted(((len(v), n) for n, v in versions.items() if len(v) >= duplicate_threshold),
                      key=lambda pair: (-pair[0], pair[1]))
        if many:
            out.append(_signal(
                manifest, "deps.duplicate-versions",
                f"{len(many)} packages are locked at {duplicate_threshold} or more versions",
                "info", 0.8, ", ".join(f"{n} x{c}" for c, n in many[:5]), 0,
                {"packages": _listed({"name": n, "versions": sorted(versions[n])[:20]}
                                     for _c, n in many)}))
    return out


def _mismatch_signal(manifest: Manifest, absent: list, where: str) -> Signal:
    return _signal(
        manifest, "deps.lock-mismatch",
        f"{len(absent)} declared dependencies are absent from {where}",
        "low", 0.6, ", ".join(absent[:6]), 0,
        {"absent": _listed(absent),
         "note": "The lock may be stale, or these packages are resolved another way."})


def _inventory_signals(manifest: Manifest) -> list:
    out = []
    if manifest.scripts:
        out.append(_signal(
            manifest, "deps.install-script",
            f"{len(manifest.scripts)} install-time scripts are declared (inventory)",
            "info", 0.9, ", ".join(s.name for s in manifest.scripts[:6]),
            manifest.scripts[0].line, {"scripts": [s.to_dict() for s in manifest.scripts[:MAX_ITEMS]]},
            (_REF_NPM_SCRIPTS,)))
    if manifest.install_script_packages:
        packages = manifest.install_script_packages
        out.append(_signal(
            manifest, "deps.install-script-packages",
            f"{len(packages)} locked packages are marked as running install scripts (inventory)",
            "info", 0.9, ", ".join(packages[:6]), 0, {"packages": _listed(packages)},
            (_REF_NPM_SCRIPTS,)))
    swaps = [d for d in manifest.directives if d.kind in ("replace", "patch")]
    if swaps:
        out.append(_signal(
            manifest, "deps.replace-directive",
            f"{len(swaps)} dependencies are redirected by replace/patch directives",
            "info", 0.9, f"{swaps[0].subject} => {swaps[0].target}", swaps[0].line,
            {"directives": _listed(d.to_dict() for d in swaps)}))
    return out


def _clean_tokens(values: Any, limit: int = 64) -> tuple:
    if isinstance(values, str):
        values = (values,)
    out = []
    for value in list(values or ())[:limit]:
        token = str(value)[:64].strip().lower().lstrip("@")
        if len(token) >= 2 and token not in out:
            out.append(token)
    return tuple(out)


def analyze_manifest(manifest: Manifest, *, lock: Optional[Manifest] = None,
                     org_tokens: Iterable = (), public_scopes: Iterable = (),
                     duplicate_threshold: int = 3) -> list:
    """Review signals for one parsed manifest, highest review priority first.

    ``lock`` is the parsed lock file that belongs to ``manifest`` (same
    ecosystem); when given, declared dependencies that are absent from it are
    reported. ``org_tokens`` are lower-case words that mark a package name as
    the organisation's own (company or product names); ``public_scopes`` adds
    npm scopes to the built-in list of well-known public ones.

    Raises ``TypeError``/``ValueError`` for wrong argument types or a ``lock``
    of another ecosystem. Signals are review priorities; none is a verdict.
    """
    if not isinstance(manifest, Manifest):
        raise TypeError("manifest must be a Manifest returned by parse_manifest")
    if lock is not None:
        if not isinstance(lock, Manifest):
            raise TypeError("lock must be a Manifest returned by parse_manifest")
        if lock.ecosystem != manifest.ecosystem or not lock.is_lock or manifest.is_lock:
            raise ValueError("lock must be a lock file of the same ecosystem as a non-lock manifest")
    tokens = _clean_tokens(org_tokens)
    scopes = _PUBLIC_NPM_SCOPES | frozenset(_clean_tokens(public_scopes, 1000))
    threshold = max(2, int(duplicate_threshold)) if isinstance(duplicate_threshold, int) else 3
    signals: list = []
    signals.extend(_secret_signals(manifest))
    signals.extend(_source_signals(manifest))
    signals.extend(_registry_signals(manifest))
    signals.extend(_confusion_signals(manifest, tokens, scopes))
    signals.extend(_range_signals(manifest, lock is not None))
    signals.extend(_lock_signals(manifest, threshold))
    signals.extend(_inventory_signals(manifest))
    if lock is not None:
        present = {_norm_name(d.name, d.ecosystem) for d in lock.dependencies}
        absent = sorted({
            d.name for d in manifest.dependencies
            if d.scope in ("runtime", "dev") and not (d.source and _is_path(d.source))
            and _norm_name(d.name, d.ecosystem) not in present})
        if absent:
            signals.append(_mismatch_signal(manifest, absent,
                                            "the lock file " + (lock.filename or lock.kind)))
    return sort_signals(signals)


# --- inventory and SBOM -----------------------------------------------------

def _manifest_list(manifests: Any) -> list:
    if isinstance(manifests, Manifest):
        return [manifests]
    items = list(manifests or ())[:MAX_MANIFESTS]
    for item in items:
        if not isinstance(item, Manifest):
            raise TypeError("manifests must be Manifest objects returned by parse_manifest")
    return items


def inventory(manifests: Iterable) -> dict:
    """Summarise parsed manifests: per-ecosystem counts and the top-level list.

    ``direct``/``transitive`` are only counted where the format says which is
    which; everything else is ``unknown``. ``top_level`` lists every dependency
    known to be direct, de-duplicated and sorted.
    """
    items = _manifest_list(manifests)
    ecosystems: dict = {}
    unique: dict = {}
    top: dict = {}
    files = []
    total = 0
    for manifest in items:
        eco = ecosystems.setdefault(manifest.ecosystem, {
            "manifests": 0, "dependencies": 0, "unique_packages": 0, "direct": 0,
            "transitive": 0, "unknown": 0, "scopes": {scope: 0 for scope in SCOPES}})
        eco["manifests"] += 1
        files.append({"filename": manifest.filename, "kind": manifest.kind,
                      "ecosystem": manifest.ecosystem, "is_lock": manifest.is_lock,
                      "dependencies": len(manifest.dependencies)})
        for dep in manifest.dependencies:
            total += 1
            eco["dependencies"] += 1
            eco["scopes"][dep.scope if dep.scope in SCOPES else "runtime"] += 1
            eco["direct" if dep.direct is True else
                "transitive" if dep.direct is False else "unknown"] += 1
            unique.setdefault(manifest.ecosystem, set()).add(_norm_name(dep.name, dep.ecosystem))
            if dep.direct is True:
                key = (dep.ecosystem, dep.name, dep.resolved_version, dep.version_spec, dep.scope)
                top.setdefault(key, {
                    "name": dep.name, "ecosystem": dep.ecosystem,
                    "version": dep.resolved_version, "version_spec": dep.version_spec,
                    "scope": dep.scope, "manifest": manifest.filename or manifest.kind})
    for name, names in unique.items():
        ecosystems[name]["unique_packages"] = len(names)
    return {
        "manifests": len(items),
        "total_dependencies": total,
        "ecosystems": {name: ecosystems[name] for name in sorted(ecosystems)},
        "top_level": [top[key] for key in sorted(top)],
        "files": sorted(files, key=lambda f: (f["filename"], f["kind"])),
    }


_PURL_SIMPLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,213}$")
_SRI = re.compile(r"^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]{20,100}={0,2})$")
_PREFIXED_HEX = re.compile(r"^(md5|sha1|sha256|sha384|sha512)[:=]([0-9a-fA-F]{32,128})$")
_BARE_HEX = re.compile(r"^[0-9a-fA-F]{40,128}$")
_HASH_ALG = {"md5": ("MD5", 32), "sha1": ("SHA-1", 40), "sha256": ("SHA-256", 64),
             "sha384": ("SHA-384", 96), "sha512": ("SHA-512", 128)}
_HEX_ALG = {40: "SHA-1", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}


_CDX_SCOPE = {"runtime": "required", "peer": "required", "optional": "optional",
              "dev": "excluded"}
_SCOPE_RANK = {"runtime": 0, "peer": 1, "optional": 2, "dev": 3}


def _enc(value: str) -> str:
    return quote(value, safe=":")


def package_url(dep: Dependency) -> Optional[str]:
    """Package URL (purl) for a dependency, or ``None`` when its name does not fit the type.

    Follows the purl type rules: npm scope as an encoded namespace and a
    lower-cased name; pypi lower-cased with ``_`` as ``-``; golang module path
    lower-cased with the last segment as name; maven ``group/artifact``; gem
    platform as a qualifier; composer ``vendor/name`` lower-cased; cargo and
    nuget by name. The version is the resolved version and is left out when the
    file does not state one.
    """
    if not isinstance(dep, Dependency):
        raise TypeError("dep must be a Dependency")
    name, eco, version = dep.name.strip(), dep.ecosystem, dep.resolved_version.strip()
    qualifiers = ""
    if eco == "npm":
        name = name.lower()
        if not _NPM_NAME.match(name):
            return None
        path = "/".join(_enc(p) for p in name.split("/"))
    elif eco == "pypi":
        name = name.lower().replace("_", "-")
        if not _PURL_SIMPLE.match(name):
            return None
        path = _enc(name)
    elif eco == "golang":
        parts = name.lower().split("/")
        if (len(parts) < 2 and "." not in name) or not all(parts) or " " in name:
            return None
        path = "/".join(_enc(p) for p in parts)
    elif eco == "maven":
        parts = name.split(":")
        if len(parts) < 2 or not parts[0] or not parts[1] or " " in name:
            return None
        path = _enc(parts[0]) + "/" + _enc(parts[1])
    elif eco == "composer":
        parts = name.lower().split("/")
        if len(parts) != 2 or not all(_PURL_SIMPLE.match(p) for p in parts):
            return None
        path = "/".join(_enc(p) for p in parts)
    elif eco in ("gem", "cargo", "nuget"):
        if not _PURL_SIMPLE.match(name):
            return None
        path = _enc(name)
        if eco == "gem" and "-" in version:
            version, platform = version.split("-", 1)
            qualifiers = "?platform=" + _enc(platform)
    else:
        return None
    return f"pkg:{eco}/{path}" + (f"@{_enc(version)}" if version else "") + qualifiers


def _hashes(integrity: str) -> list:
    """CycloneDX hash objects for an integrity string, when it decodes cleanly."""
    out = []
    for token in integrity.split()[:4]:
        sri = _SRI.match(token)
        prefixed = _PREFIXED_HEX.match(token)
        if sri:
            alg, size = _HASH_ALG[sri.group(1)]
            try:
                digest = base64.b64decode(sri.group(2), validate=True).hex()
            except (binascii.Error, ValueError):
                continue
            if len(digest) == size:
                out.append({"alg": alg, "content": digest})
        elif prefixed:
            alg, size = _HASH_ALG[prefixed.group(1).lower()]
            if len(prefixed.group(2)) == size:
                out.append({"alg": alg, "content": prefixed.group(2).lower()})
        elif _BARE_HEX.match(token) and len(token) in _HEX_ALG:
            out.append({"alg": _HEX_ALG[len(token)], "content": token.lower()})
    return out


def to_cyclonedx(manifests: Iterable, *, now: Optional[_dt.datetime] = None) -> dict:
    """Minimal CycloneDX 1.5 JSON SBOM (as a ``dict``) for the given manifests.

    One ``library`` component per distinct package URL, sorted by purl.
    Dependencies taken from a local path and names that do not fit their purl
    type are left out. ``version`` is the resolved version; a component whose
    file only gives a range has no ``version`` and carries the range in the
    ``raven:version-spec`` property. No serial number or timestamp is generated
    unless ``now`` is given, so the output is deterministic.
    """
    items = _manifest_list(manifests)
    components: dict = {}
    for manifest in items:
        for dep in manifest.dependencies:
            if dep.source and _is_path(dep.source):
                continue
            purl = package_url(dep)
            if not purl:
                continue
            scope = dep.scope if dep.scope in SCOPES else "runtime"
            existing = components.get(purl)
            if existing is not None:
                if _SCOPE_RANK[scope] < _SCOPE_RANK[existing["properties"][0]["value"]]:
                    existing["scope"] = _CDX_SCOPE[scope]
                    existing["properties"][0]["value"] = scope
                continue
            name, group = dep.name, ""
            if dep.ecosystem == "maven":
                group, name = dep.name.split(":")[0], dep.name.split(":")[1]
            elif dep.ecosystem == "npm" and dep.name.startswith("@") and "/" in dep.name:
                group, name = dep.name.split("/", 1)
            elif dep.ecosystem == "composer":
                group, name = dep.name.split("/", 1)
            component: dict = {"type": "library", "bom-ref": purl}
            if group:
                component["group"] = group
            component["name"] = name
            if dep.resolved_version:
                component["version"] = dep.resolved_version
            component["scope"] = _CDX_SCOPE[scope]
            hashes = _hashes(dep.integrity)
            if hashes:
                component["hashes"] = hashes
            component["purl"] = purl
            properties = [{"name": "raven:scope", "value": scope},
                          {"name": "raven:manifest", "value": manifest.filename or manifest.kind}]
            if not dep.resolved_version and dep.version_spec:
                properties.append({"name": "raven:version-spec", "value": dep.version_spec})
            component["properties"] = properties
            components[purl] = component
    metadata: dict = {"tools": {"components": [
        {"type": "application", "name": "raven-recon dependency_manifest"}]}}
    if now is not None:
        if not isinstance(now, _dt.datetime):
            raise TypeError("now must be a datetime")
        metadata["timestamp"] = now.replace(microsecond=0).isoformat()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": metadata,
        "components": [components[purl] for purl in sorted(components)],
    }
