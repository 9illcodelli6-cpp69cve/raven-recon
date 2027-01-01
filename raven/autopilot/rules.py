"""Rules of engagement for a run: the operator's scope and limits, tightened by the program's own text.

A policy text can only make a run stricter. It lowers the rate, adds exclusions, asks for a header, closes
Auto; it never adds a host, raises a limit or answers a question for the operator. What the text leaves
open becomes a *blocker* of Auto that names what the operator has to decide.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Iterable, List, Optional
from urllib.parse import urlsplit

from ..scope import Scope, hostname

MAX_RATE, MAX_REQUESTS, MAX_MINUTES = 20.0, 50_000, 24 * 60
DEFAULT_RATE, DEFAULT_REQUESTS, DEFAULT_MINUTES = 3.0, 3000, 120
MAX_PROFILE_CHARS = 1_000_000
AUTOMATION = ("allowed", "forbidden", "unknown")
RISKS = ("safe", "intrusive")                     # state-changing steps are never automatic

# Names under which unrelated people get their own host: a wildcard there is nobody's scope. Not the whole
# Public Suffix List: the common registries' second levels and the hosting names hunters meet.
_SECOND_LEVEL = frozenset("co com net org gov edu ac mil or ne go gob gouv gv nom ltd plc sch muni k12 info biz".split())
SHARED_HOSTING = frozenset("""
github.io githubusercontent.com gitlab.io pages.dev workers.dev r2.dev vercel.app netlify.app web.app firebaseapp.com
appspot.com run.app cloudfunctions.net googleusercontent.com storage.googleapis.com googleapis.com firebaseio.com
amazonaws.com s3.amazonaws.com cloudfront.net elasticbeanstalk.com awsapprunner.com on.aws lambda-url.us-east-1.on.aws
azurewebsites.net azureedge.net azurefd.net blob.core.windows.net core.windows.net cloudapp.azure.com windows.net
herokuapp.com herokudns.com onrender.com fly.dev railway.app ngrok.io ngrok-free.app ngrok.app trycloudflare.com
myshopify.com wordpress.com wixsite.com webflow.io squarespace.com blogspot.com zendesk.com atlassian.net freshdesk.com
digitaloceanspaces.com ondigitalocean.app supabase.co hf.space replit.app glitch.me surge.sh oraclecloud.com
""".split())
# Hosts of public authorities. Their programs are real, but run by rules a parser should not judge.
_AUTHORITY = re.compile(r"(?:^|\.)(?:gov|mil|gouv|gob|govt|gv|go|idf)(?:\.[a-z]{2})?$|(?:^|\.)(?:nato|europa|un|icrc)\.(?:int|eu|org)$")


def too_broad(rule: str) -> str:
    """Why a wildcard rule covers other people's hosts, or ``""``."""
    if not rule.startswith("*."):
        return ""
    base = rule[2:]
    labels = base.split(".")
    if len(labels) < 2 or len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SECOND_LEVEL:
        return f"{rule} covers a whole public suffix"
    if base in SHARED_HOSTING or re.fullmatch(r"s3[.-][a-z0-9-]+\.amazonaws\.com|[a-z0-9-]+\.(?:run\.app|cloudapp\.azure\.com|on\.aws)", base):
        return f"{rule} covers customers of a hosting service"
    return ""


def authority(host: str) -> bool:
    return bool(_AUTHORITY.search(host.removeprefix("*.")))


def _window(text: str) -> tuple:
    m = re.fullmatch(r"\s*([01]?\d|2[0-3]):([0-5]\d)\s*-\s*([01]?\d|2[0-3]):([0-5]\d)\s*(?:utc|z)?\s*", str(text), re.I)
    if not m:
        raise ValueError('window must look like "08:00-18:00" (UTC)')
    h1, m1, h2, m2 = map(int, m.groups())
    if (h1, m1) == (h2, m2):
        raise ValueError("window must not be empty")
    return h1 * 60 + m1, h2 * 60 + m2


def _deny(item: str) -> str:
    """``/path``, ``host/path`` or a URL, as ``host/path`` or ``/path``."""
    item = str(item).strip()
    if "://" in item:
        u = urlsplit(item)
        item = (u.hostname or "") + (u.path or "/")
    host, _, path = item.partition("/")
    if host:
        host = host.lower() if host.startswith("*.") else hostname(host.partition(":")[0])
    if len(item) > 500 or any(ord(c) < 33 for c in item) or "/" not in item:
        raise ValueError(f"deny_paths: {item[:80]!r} is not a path, host/path or URL")
    return f"{host}/{path}"


@dataclass(frozen=True)
class Rules:
    include: tuple
    exclude: tuple = ()
    ports: tuple = (80, 443)
    rate: float = DEFAULT_RATE                    # requests per second and host
    max_requests: int = DEFAULT_REQUESTS
    max_minutes: int = DEFAULT_MINUTES
    automation: str = "unknown"                   # what the program says about automated testing
    reviewed: bool = False                        # the operator read the rules and they permit automated testing
    allow: tuple = ("safe",)
    deny_paths: tuple = ()
    deny_checks: tuple = ()                       # check ids or tags
    headers: tuple = ()                           # identification the program asks for
    window: Optional[tuple] = None                # minutes of the day, UTC
    respect_robots: bool = True
    blockers: tuple = ()                          # open questions of the policy text
    notes: tuple = ()

    def __post_init__(self):
        scope = Scope(list(self.include), list(self.exclude), list(self.ports))      # validates and normalises
        put = lambda k, v: object.__setattr__(self, k, v)  # noqa: E731
        put("include", tuple(scope.include)), put("exclude", tuple(scope.exclude)), put("ports", tuple(scope.ports))
        for name, low, high in (("rate", 0.01, MAX_RATE), ("max_requests", 1, MAX_REQUESTS), ("max_minutes", 1, MAX_MINUTES)):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
                raise ValueError(f"{name} must be between {low:g} and {high:g}")
        put("max_requests", int(self.max_requests))
        if self.automation not in AUTOMATION:
            raise ValueError("automation must be one of " + ", ".join(AUTOMATION))
        for name in ("reviewed", "respect_robots"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be true or false")
        if set(self.allow) - {"safe", "intrusive", "state_changing"}:
            raise ValueError("allow takes safe, intrusive and state_changing")
        put("allow", tuple(dict.fromkeys(("safe", *self.allow))))
        put("deny_paths", tuple(dict.fromkeys(map(_deny, self.deny_paths))))
        put("deny_checks", tuple(dict.fromkeys(str(c).strip().lower() for c in self.deny_checks if str(c).strip())))
        pairs = self.headers.items() if isinstance(self.headers, dict) else self.headers
        pairs = tuple((str(k).strip(), str(v).strip()) for k, v in pairs)
        if any(not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}", k) or not v or len(v) > 500 or any(ord(c) < 32 or ord(c) > 255 for c in v) for k, v in pairs):
            raise ValueError("headers: a name or value is not valid")
        put("headers", pairs)
        if isinstance(self.window, str):
            put("window", _window(self.window))

    @property
    def scope(self) -> Scope:
        return Scope(list(self.include), list(self.exclude), list(self.ports))

    def auto_blockers(self) -> List[str]:
        """Everything that keeps Auto off. Empty = the operator may switch it on."""
        out = [f"{b}: name the hosts of the program instead" for b in map(too_broad, self.include) if b]
        out += [f"{h}: a public authority's host, work in Manual" for h in self.include if authority(h)]
        if self.automation == "forbidden":
            out.append("the program's rules do not allow automated testing: work in Manual, and keep to what they allow")
        elif not self.reviewed:
            out.append("confirm that you read the program's rules and that they allow automated testing")
        return out + list(self.blockers)

    def fingerprint(self) -> str:
        """Changes with anything that widens or narrows a run; an Auto permission is bound to it."""
        data = {k: v for k, v in asdict(self).items() if k not in ("notes",)}
        return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()

    def to_dict(self) -> dict:
        out = asdict(self)
        out["window"] = None if self.window is None else "{:02d}:{:02d}-{:02d}:{:02d}".format(
            *divmod(self.window[0], 60), *divmod(self.window[1], 60))
        out["headers"] = [list(h) for h in self.headers]
        return json.loads(json.dumps(out))


_FIELDS = {"include", "exclude", "ports", "rate", "max_requests", "max_minutes", "automation", "reviewed", "allow",
           "deny_paths", "deny_checks", "headers", "window", "respect_robots"}
_LISTS = ("include", "exclude", "ports", "allow", "deny_paths", "deny_checks")


def from_dict(data: Any, **base) -> Rules:
    """An engagement profile. Unknown keys are an error: a typo must not silently drop a limit."""
    if not isinstance(data, dict):
        raise ValueError("the profile must be a JSON object")
    extra = sorted(str(k)[:40] for k in data if k not in _FIELDS)
    if extra:
        raise ValueError("unknown profile key: " + ", ".join(extra[:10]))
    data = {**base, **data}
    for name in _LISTS:
        if name in data and (not isinstance(data[name], (list, tuple)) or len(data[name]) > 2000):
            raise ValueError(f"{name} must be a list")
    if not isinstance(data.get("headers", ()), (dict, list, tuple)):
        raise ValueError("headers must be an object")
    if not data.get("include"):
        raise ValueError("the scope is empty: name the hosts the program lets you test")
    return Rules(**{k: tuple(v) if k in _LISTS else v for k, v in data.items()})


def load_profile(text: str, **base) -> Rules:
    if len(text) > MAX_PROFILE_CHARS:
        raise ValueError("the profile is too large")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"the profile is not valid JSON: {exc}") from None
    return from_dict(data, **base)


# What a prohibited technique closes in RAVEN. The rest of the list (social engineering, physical ...) RAVEN does not do.
_TECHNIQUE_CHECKS = {"denial_of_service": ("smuggling", "time", "race"), "brute_force": ("jwt.weak_secret",)}
_PATHS = re.compile(r"(?<![\w.:/])(/[A-Za-z0-9_\-.~%/*]{2,200})")
_FORBIDS = re.compile(r"\b(?:do not|don't|must not|never|not allowed|prohibited|forbidden|out of scope|avoid|refrain)\b", re.I)


def with_policy(rules: Rules, text: str) -> Rules:
    """``rules`` tightened by the program's policy text. Never wider than ``rules``."""
    from ..reportkit.program_policy import parse_policy
    policy = parse_policy(text)
    blockers, notes = list(rules.blockers), list(rules.notes)
    exclude, deny = list(rules.exclude), list(rules.deny_paths)

    rate = rules.rate
    stated = policy.max_requests_per_second
    if stated:
        rate = max(0.01, min(rate, stated))
        notes.append(f"the program states at most {stated:g} requests per second")
    elif policy.rate_limits:
        notes.append("the program mentions a request rate without a clear limit: check it")

    word = policy.automation_allowed
    stances = {r.stance for r in policy.automation}
    automation = rules.automation
    if word == "no" or "forbidden" in stances:
        automation = "forbidden"
    elif word == "yes" and automation == "unknown":
        automation = "allowed"
    for rule in policy.automation[:5]:
        notes.append(f"about automation: {rule.sentence}")

    for asset in policy.out_of_scope_assets:
        name = asset.identifier.lower()
        if asset.asset_type in ("domain", "wildcard", "ip"):
            try:
                Scope([name], [], [443])
                exclude.append(name)
            except ValueError:
                blockers.append(f"out-of-scope entry {name[:100]!r} could not be read: add it to exclude yourself")
        elif asset.asset_type == "url" or "://" in name or "/" in name and "." in name.split("/")[0]:
            try:
                deny.append(_deny(name))
            except ValueError:
                blockers.append(f"out-of-scope entry {name[:100]!r} could not be read: add it to deny_paths yourself")
    for line in text.splitlines()[:12_000]:
        if len(line) <= 2000 and _FORBIDS.search(line):
            for path in _PATHS.findall(line):
                if not path.startswith("//"):
                    deny.append(path.rstrip(".") or "/")

    checks = list(rules.deny_checks)
    for technique, closed in _TECHNIQUE_CHECKS.items():
        item = policy.technique(technique)
        if item is not None and item.status == "prohibited":
            checks += closed
    given = {k.lower() for k, _ in rules.headers}
    for ident in policy.required_identifiers:
        if ident.kind == "header" and ident.name and ident.name.lower() not in given:
            blockers.append(f"the program asks for the header {ident.name}: give it with your own value")
        elif ident.kind != "header":
            notes.append(f"the program asks for an identifier: {ident.sentence}")
    if policy.testing_windows and rules.window is None:
        blockers.append("the program names a testing window: set window (UTC) in the profile")
    if policy.truncated:
        blockers.append("the policy text was not read completely: shorten it to the rules and the scope")
    return replace(rules, rate=rate, automation=automation, exclude=tuple(dict.fromkeys(exclude)),
                   deny_paths=tuple(dict.fromkeys(deny)), deny_checks=tuple(dict.fromkeys(checks)),
                   blockers=tuple(dict.fromkeys(blockers)), notes=tuple(dict.fromkeys(n[:400] for n in notes))[:60])
