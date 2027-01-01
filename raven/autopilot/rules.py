"""Rules of engagement for a run: the operator's scope and limits, tightened by the program's own text.

A policy text can only make a run stricter. It lowers the rate, adds exclusions, asks for a header, closes
Auto; it never adds a host, raises a limit or answers a question for the operator. What the text leaves
open becomes a *blocker* of Auto that names what the operator has to decide.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Iterable, List, Optional
from urllib.parse import urlsplit

from ..scope import Scope, hostname, matches, rule

MAX_RATE, MAX_REQUESTS, MAX_MINUTES = 20.0, 50_000, 24 * 60
DEFAULT_RATE, DEFAULT_REQUESTS, DEFAULT_MINUTES = 3.0, 3000, 120
MAX_PROFILE_CHARS = 1_000_000
AUTOMATION = ("allowed", "forbidden", "unknown")
RISKS = ("safe", "intrusive")                     # state-changing steps are never automatic
GRAPHQL = "graphql_read"                          # in ``allow``: one GraphQL query by POST counts as a read (``active.gqlread``)

# Names under which unrelated people get their own host: a wildcard there is nobody's scope. Not the whole
# Public Suffix List: the common registries' second levels and the hosting names hunters meet.
_SECOND_LEVEL = frozenset("co com net org gov govt edu ac mil or ne go gob gub gouv gv nom ltd plc sch muni k12 info biz".split())
_REGISTRY = frozenset("""
me.uk nhs.uk police.uk id.au asn.au geek.nz gen.nz kiwi.nz maori.nz iwi.nz school.nz health.nz cri.nz ad.jp ed.jp gr.jp lg.jp
gen.tr web.tr av.tr bel.tr bbs.tr tel.tr dr.tr pol.tr firm.in ind.in gen.in res.in nic.in in.th mi.th idv.tw game.tw club.tw ebiz.tw
idv.hk per.sg web.id my.id desa.id web.za nis.za school.za law.za asso.fr tm.fr idf.il re.kr pe.kr adv.br blog.br eng.br eti.br
firm.ro waw.pl uk.com us.com eu.com de.com br.com cn.com co.com jpn.com ru.com sa.com za.com gb.net uk.net se.net com.de
""".split())
_US_CA = re.compile(r"(?:(?:k12|cc|lib|state|gen|tec)\.)?[a-z]{2}\.us|(?:ab|bc|mb|nb|nf|nl|ns|nt|nu|on|pe|qc|sk|yk)\.ca")
SHARED_HOSTING = frozenset("""
github.io githubusercontent.com gitlab.io pages.dev workers.dev r2.dev vercel.app netlify.app web.app firebaseapp.com
appspot.com run.app cloudfunctions.net googleusercontent.com storage.googleapis.com googleapis.com firebaseio.com
amazonaws.com s3.amazonaws.com cloudfront.net elasticbeanstalk.com awsapprunner.com on.aws lambda-url.us-east-1.on.aws
azurewebsites.net azureedge.net azurefd.net blob.core.windows.net core.windows.net cloudapp.azure.com windows.net
herokuapp.com herokudns.com onrender.com fly.dev railway.app ngrok.io ngrok-free.app ngrok.app trycloudflare.com
myshopify.com wordpress.com wixsite.com webflow.io squarespace.com blogspot.com zendesk.com atlassian.net freshdesk.com
digitaloceanspaces.com ondigitalocean.app supabase.co hf.space replit.app glitch.me surge.sh oraclecloud.com
bitbucket.io readthedocs.io gitbook.io deno.dev now.sh vercel.dev repl.co replit.dev csb.app stackblitz.io notion.site framer.app
framer.website streamlit.app lovable.app bubbleapps.io weebly.com tumblr.com wixstudio.io myqcloud.com aliyuncs.com
linodeobjects.com wasabisys.com backblazeb2.com scw.cloud your-server.de akamaized.net akamaiedge.net edgekey.net edgesuite.net
fastly.net cloudflare.net b-cdn.net trafficmanager.net azure-api.net azurecontainerapps.io sharepoint.com onmicrosoft.com force.com
duckdns.org ddns.net hopto.org nip.io sslip.io xip.io ngrok.dev loca.lt translate.goog
""".split())
# Here every level is the provider's (region, service), so no wildcard below is one customer's.
_CLOUD = ("amazonaws.com", "on.aws", "elasticbeanstalk.com", "awsapprunner.com", "run.app", "cloudapp.azure.com", "core.windows.net",
          "azurecontainerapps.io", "oraclecloud.com", "aliyuncs.com", "myqcloud.com")
# Hosts of public authorities. Their programs are real, but run by rules a parser should not judge.
_AUTHORITY = re.compile(r"(?:^|\.)(?:gov|mil|gouv|gob|gub|govt|gv|go|idf|fgov|police|parliament|nhs|mod)(?:\.[a-z]{2})?$"
                        r"|(?:^|\.)(?:(?:nato|who)\.int|europa\.eu|(?:un|icrc)\.org|(?:gc|canada)\.ca|admin\.ch|bund\.de|fed\.us|(?:state\.)?[a-z]{2}\.us)$")


def too_broad(pattern: str) -> str:
    """Why a wildcard rule covers other people's hosts, or ``""``."""
    if not pattern.startswith("*."):
        return ""
    base = pattern[2:]
    labels = base.split(".")
    if len(labels) < 2 or len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SECOND_LEVEL \
            or base in _REGISTRY or _US_CA.fullmatch(base):
        return f"{pattern} covers a whole public suffix"
    if base in SHARED_HOSTING or any(base == c or base.endswith("." + c) for c in _CLOUD):
        return f"{pattern} covers customers of a hosting service"
    return ""


def authority(host: str) -> bool:
    return bool(_AUTHORITY.search(host.removeprefix("*.")))


def covers(wide: str, pattern: str) -> bool:
    """Every host of ``pattern`` is a host of ``wide``. ``*.a.com`` does not cover ``a.com``, nor the other way round."""
    if pattern.startswith("*."):
        return wide.startswith("*.") and (pattern == wide or pattern.endswith(wide[1:]))
    return matches(pattern, wide)


def _window(text: Any) -> tuple:
    if isinstance(text, (tuple, list)) and len(text) == 2 and all(type(v) is int and 0 <= v < 1440 for v in text) and text[0] != text[1]:
        return tuple(text)                       # minutes, as kept
    m = re.fullmatch(r"\s*([01]?\d|2[0-3]):([0-5]\d)\s*-\s*([01]?\d|2[0-3]):([0-5]\d)\s*(?:utc|z)?\s*", str(text), re.I)
    if not m:
        raise ValueError('window must look like "08:00-18:00" (UTC)')
    h1, m1, h2, m2 = map(int, m.groups())
    if (h1, m1) == (h2, m2):
        raise ValueError("window must not be empty")
    return h1 * 60 + m1, h2 * 60 + m2


def _deny(item: str) -> str:
    """``/path``, ``host/path`` or a URL, as ``host/path`` or ``/path``. A query or a port is dropped: the rule gets wider."""
    item = str(item).strip()
    full = item
    if "://" in item:
        item = item.split("://", 1)[1]
        item += "" if "/" in item else "/"
        if not re.match(r"[^/]", item):
            raise ValueError(f"deny_paths: {full[:80]!r} names no host")
    item = re.split(r"[?#]", item, maxsplit=1)[0]
    host, _, path = item.partition("/")
    if len(full) > 500 or any(ord(c) < 33 for c in full) or "/" not in item:
        raise ValueError(f"deny_paths: {full[:80]!r} is not a path, host/path or URL")
    if host:
        host = host.rpartition("@")[2]
        host = rule(re.sub(r"(?<=[^:]):\d*$|(?<=\]):\d*$", "", host) if host.count(":") == 1 or "]" in host else host)
    return f"{host}/{path.lstrip('/')}"


_ROUTING_HEADERS = frozenset("host content-length transfer-encoding connection upgrade te trailer x-method-override".split())


@dataclass(frozen=True)
class Rules:
    include: tuple
    exclude: tuple = ()
    ports: tuple = (80, 443)
    rate: float = DEFAULT_RATE                    # requests per second, all hosts together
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
        allow = tuple(str(a).replace("-", "_") for a in self.allow)
        if set(allow) - {"safe", "intrusive", "state_changing", GRAPHQL}:
            raise ValueError("allow takes safe, intrusive, state_changing and graphql_read")
        put("allow", tuple(dict.fromkeys(("safe", *allow))))
        put("deny_paths", tuple(dict.fromkeys(map(_deny, self.deny_paths))))
        put("deny_checks", tuple(dict.fromkeys(str(c).strip().lower() for c in self.deny_checks if str(c).strip())))
        pairs = self.headers.items() if isinstance(self.headers, dict) else self.headers
        try:
            pairs = tuple((str(k).strip(), str(v).strip()) for k, v in pairs)
        except TypeError:
            raise ValueError("headers must be an object") from None
        if any(k.lower() in _ROUTING_HEADERS or k.lower().startswith("x-http-method") for k, _ in pairs):
            raise ValueError("headers: only headers that identify you, none that decide where a request goes or what it does")
        if any(not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}", k) or not v or len(v) > 500 or any(ord(c) < 32 or ord(c) > 255 for c in v) for k, v in pairs):
            raise ValueError("headers: a name or value is not valid")
        put("headers", pairs)
        if self.window is not None:
            put("window", _window(self.window))

    @property
    def scope(self) -> Scope:
        return Scope(list(self.include), list(self.exclude), list(self.ports))

    def auto_blockers(self) -> List[str]:
        """Everything that keeps Auto off. Empty = the operator may switch it on."""
        out = [f"{b}: name the hosts of the program instead" for b in map(too_broad, self.include) if b]
        out += [f"{h}: a public authority's host, work in Manual" for h in self.include if authority(h)]
        if all(any(r == e or matches(r.removeprefix("*."), e) for e in self.exclude) for r in self.include):
            out.append("the excluded hosts leave nothing of the scope")
        unknown = _unknown_checks(self.deny_checks)
        if unknown:
            out.append("deny_checks names no check, tag or tool: " + ", ".join(unknown[:10]))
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


def _unknown_checks(names: tuple) -> list:
    """Entries that close nothing: a typo there would leave open what the operator wanted closed."""
    if not names:
        return []
    from ..active import registry
    checks = registry.load()
    known = {c.lower() for c in checks} | {t.lower() for c in checks.values() for t in c.info.tags} | {t.lower() for t in registry.tools()}
    return [n for n in names if n not in known]


_FIELDS = {"include", "exclude", "ports", "rate", "max_requests", "max_minutes", "automation", "reviewed", "allow",
           "deny_paths", "deny_checks", "headers", "window", "respect_robots"}
_LISTS = ("include", "exclude", "ports", "allow", "deny_paths", "deny_checks")


def from_dict(data: Any, **base) -> Rules:
    """An engagement profile. Unknown keys are an error: a typo must not silently drop a limit.
    ``base`` is the scope of the command line; with both, the profile must cover it, and both exclude lists count."""
    if not isinstance(data, dict):
        raise ValueError("the profile must be a JSON object")
    extra = sorted(str(k)[:40] for k in data if k not in _FIELDS)
    if extra:
        raise ValueError("unknown profile key: " + ", ".join(extra[:10]))
    for name in _LISTS:
        for source in (data, base):
            value = source.get(name, ())
            if not isinstance(value, (list, tuple)) or len(value) > 2000:
                raise ValueError(f"{name} must be a list")
            if name != "ports" and not all(isinstance(v, str) for v in value):
                raise ValueError(f"{name} must be a list of texts")
    if not isinstance(data.get("headers", ()), (dict, list, tuple)):
        raise ValueError("headers must be an object")
    merged = {**base, **data}
    if base.get("include") and data.get("include"):
        named, listed = [rule(v) for v in base["include"]], [rule(v) for v in data["include"]]
        beyond = [n for n in named if not any(covers(r, n) for r in listed)]
        if beyond:
            raise ValueError("not in the scope of the profile: " + ", ".join(beyond[:10]))
        merged["include"] = named
    merged["exclude"] = [*base.get("exclude", ()), *data.get("exclude", ())]
    if not merged.get("include"):
        raise ValueError("the scope is empty: name the hosts the program lets you test")
    return Rules(**{k: tuple(v) if k in _LISTS else v for k, v in merged.items()})


def _once(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key is given twice")
    return out


def load_profile(text: str, **base) -> Rules:
    if len(text) > MAX_PROFILE_CHARS:
        raise ValueError("the profile is too large")
    try:
        data = json.loads(text, object_pairs_hook=_once)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"the profile is not valid JSON: {exc}") from None
    return from_dict(data, **base)


# ── comparing two sets of rules ──────────────────────────────────────────────

def _minutes(window: Optional[tuple]) -> set:
    if window is None:
        return set(range(1440))
    start, end = window
    return set(range(start, end)) if start < end else {*range(start, 1440), *range(end)}


def looser(old: Rules, new: Rules) -> List[str]:
    """Everything in which ``new`` permits more than ``old``. ``reviewed`` is no limit but the operator's word, which a
    new run asks for anew."""
    out = [f"the scope gets {n}" for n in new.include if not any(covers(o, n) for o in old.include)]
    out += [f"port {p} is new" for p in new.ports if p not in old.ports]
    out += [f"{o} is no longer excluded" for o in old.exclude if not any(covers(n, o) for n in new.exclude)]
    out += [f"{label} goes from {getattr(old, k):g} to {getattr(new, k):g}" for k, label in
            (("rate", "the rate"), ("max_requests", "the request budget"), ("max_minutes", "the time")) if getattr(new, k) > getattr(old, k)]
    out += [f"{o} is no longer left alone" for o in old.deny_paths if o not in new.deny_paths]
    out += [f"{o} is no longer closed" for o in old.deny_checks if o not in new.deny_checks]
    out += ["GraphQL queries by POST are new" if r == GRAPHQL else f"risk class {r} is new" for r in new.allow if r not in old.allow]
    out += [f"the header {k} is missing" for k, v in old.headers if (k, v) not in new.headers]
    out += [f"an open question of the program's rules is gone: {b}" for b in old.blockers if b not in new.blockers]
    if old.automation == "forbidden" != new.automation:
        out.append("the program forbids automation")
    if not _minutes(new.window) <= _minutes(old.window):
        out.append("the testing hours are longer")
    if old.respect_robots and not new.respect_robots:
        out.append("robots.txt would be ignored")
    return out


def both(old: Rules, new: Rules) -> Rules:
    """The stricter of each limit. Raises ``ValueError`` where neither side lies within the other."""
    def union(name):
        return tuple(dict.fromkeys((*getattr(old, name), *getattr(new, name))))

    def inside(a, b):
        return all(any(covers(o, n) for o in a) for n in b)
    include = new.include if inside(old.include, new.include) else old.include if inside(new.include, old.include) else ()
    ports = tuple(p for p in old.ports if p in new.ports)
    hours = [w for w in (new.window, old.window) if _minutes(w) <= _minutes(old.window) & _minutes(new.window)]
    if not include or not ports or not hours:
        raise ValueError("the two " + ("scopes" if not include or not ports else "testing hours") + " do not lie within each other")
    return replace(new, include=include, ports=ports, window=hours[0], exclude=union("exclude"), deny_paths=union("deny_paths"),
                   deny_checks=union("deny_checks"), headers=union("headers"), blockers=union("blockers"), notes=union("notes"),
                   allow=tuple(r for r in old.allow if r in new.allow), respect_robots=old.respect_robots or new.respect_robots,
                   automation="forbidden" if "forbidden" in (old.automation, new.automation) else
                   new.automation if new.automation != "unknown" else old.automation,
                   **{k: min(getattr(old, k), getattr(new, k)) for k in ("rate", "max_requests", "max_minutes")})


def restored(data: Any) -> Rules:
    """``Rules.to_dict()`` back again."""
    if not isinstance(data, dict):
        raise ValueError("the saved rules are damaged")
    try:
        return Rules(**{k: tuple(map(tuple, v)) if k == "headers" else tuple(v) if isinstance(v, list) else v for k, v in data.items()})
    except TypeError:
        raise ValueError("the saved rules are damaged") from None


# What a prohibited technique closes in RAVEN. The rest of the list (social engineering, physical ...) RAVEN does not do.
_TECHNIQUE_CHECKS = {"denial_of_service": ("smuggling", "sqli.time", "cmdi.time", "race", "h2race"), "brute_force": ("jwt.weak_secret",)}
MAX_LINE, MAX_SENTENCE = 2000, 600                # longer ones program_policy does not interpret
_TARGET = re.compile(r"(?<![\w.:/<@-])((?:https?://)?(?:\*\.)?(?:[a-z0-9-]{1,63}\.){1,8}[a-z][a-z0-9-]{1,62}(?::\d{1,5})?)?(/[A-Za-z0-9_\-.~%/*]{1,300})", re.I)
_ITEM = re.compile(r"\s*(?:[-+*\u2022\u00b7|]|\d{1,3}[.)]|[`\"'(]*(?:https?://|/))")
_FORBIDS = re.compile(r"n't\b|\b(?:not|never|no|dont|cannot|prohibit\w*|forbid\w*|forbidden|out[ -]of[ -]scope|off[ -]limits|exclu\w+|except\w*|"
                      r"other than|avoid|refrain|disallowed|banned|restricted|stay away|keep away|leave alone)\b", re.I)
# Said of automated testing, in words program_policy does not read. Not of reports that a scanner wrote.
_ROBOT = re.compile(r"\b(?:scan(?:s|ning)?|bots?|automated (?:means|prob\w+|script\w*|assess\w*|exploit\w*|enumerat\w*|software|programs?|solutions?|"
                    r"analysis|methods?|techniques?|process\w*))\b", re.I)
_ABOUT_REPORTS = re.compile(r"\b(?:report\w*|submi\w+|finding\w*|results?|outputs?|accept\w*|eligible|reward\w*|bount\w+|valid\w*|proof|poc|issues?)\b", re.I)
_BY_HAND = re.compile(r"\bmanual (?:security )?(?:testing|research|pentest\w*) (?:program\w*|only)\b|\bmanual(?:ly)?(?: \w+){0,2} only\b|\bonly (?:\w+ ){0,2}manual(?:ly)?\b|\bmust be (?:\w+ )?manual(?:ly)?\b", re.I)
_ASKS_HEADER = re.compile(r"\b(?:add|include|append|set|send|attach|use|provide|put|pass|insert|carry)\b[^.]{0,80}\b(?:headers?|user[- ]?agent)\b"
                          r"|\b(?:request|http|custom|identification) headers?\s{0,3}[:=]|\buser[- ]?agent\s{0,3}[:=]", re.I)
_NOT_ASKED = re.compile(r"\b(?:missing|lack\w*|absen\w*|spoof\w*|inject\w*|attack\w*|vulnerab\w*|report\w*|finding\w*|submission\w*|hsts|csp)\b", re.I)
# "Only api.example.com is in scope", "nothing but ...": the named host is the scope, not an exclusion.
_BUT = r"(?:but|except|other than|outside|than|apart from|besides)"
_NOTHING_BUT = re.compile(rf"\b(?:anything|nothing|any other \w+|no other \w+) {_BUT}\b|(?:\b(?:no|not|never|none)|n't)\b[^,;]{{0,80}}\b(?!than){_BUT}\b"
                          rf"|\beverything {_BUT}\b.{{0,300}}\b(?:out[ -]of[ -]scope|not|prohibited|forbidden|off[ -]limits)\b", re.I)
_ONLY = re.compile(r"\bonly\b.{0,300}\b(?:in[ -]scope|eligible|test\w*)\b|\b(?:test\w*|scope|targets?)\b.{0,80}\bonly\b", re.I)
_EXCEPT = re.compile(r"\b(?:except|excluding|other than|apart from|besides|but not|not including|without)\b", re.I)
_HOST = re.compile(r"(?<![\w@.-])((?:\*\.)?(?:[a-z0-9-]{1,63}\.){1,8}[a-z][a-z0-9-]{1,62})(?![\w-])", re.I)
_DAYS = re.compile(r"\b(?:week-?days?|week-?ends?|(?:mon|tues|wednes|thurs|fri|satur|sun)days?|holidays?|business days?|daily|days?)\b", re.I)
# Words that carry a rule in the languages programs write in. One is enough: the line was not understood.
_FOREIGN = re.compile(r"\b(?:verboten\w*|untersagt\w*|nicht|keine[nrms]?|anfragen|erlaubt\w*|d\u00fcrfen|ausgeschlossen\w*|"
                      r"interdit\w*|requ\u00eates?|autoris\u00e9\w*|d\u00e9fense de|n'est pas|ne pas|hors p\u00e9rim\u00e8tre|"
                      r"prohibid\w*|permitid\w*|solicitudes|peticiones|fuera de alcance|proibid\w*|n\u00e3o|requisi\u00e7\u00f5es|"
                      r"vietat\w*|consentit\w*|richieste|non \u00e8|niet|geen|verzoeken|toegestaan|verboden|"
                      r"zabronion\w*|zakaz\w*|nie wolno|dozwolon\w*|zak\u00e1z\w*|yasak\w*|izin verilm\w*|f\u00f6rbjud\w*|inte till\u00e5t\w*|"
                      r"forbudt|ikke|kielletty\w*|interzis\w*|dilarang|tidak)\b", re.I)
# The line names something that is not theirs, or asks to keep away from it, in words that do not forbid by themselves.
_LEAVE = re.compile(r"\b(?:hands off|skip|steer clear|stay off|keep off|on-?call|real (?:money|people|customers?|users?))\b|\bleav(?:e|ing)\b[^.]{0,60}\b(?:out|alone|untouched)\b|\b(?:run|hosted|operated|managed|owned|provided) by\b|"
                    r"\b(?:third[- ]part(?:y|ies)|vendor|partner|supplier|belongs? to|(?:its|their) own (?:program\w*|policy)|internal|"
                    r"(?:are|is) out\b|unauthori[sz]ed|no testing|not (?:ours|owned|authori[sz]ed))\b", re.I)
_HEADING = re.compile(r"[\W_]{0,10}(?:out[ -]of[ -]scope|not[ -]in[ -]scope|exclu(?:sions?|ded)(?: (?:assets|targets|domains|hosts|from scope))?|"
                      r"off[ -]limits|do not test|prohibited(?: (?:assets|targets))?)[\W_]{0,10}", re.I)
_TOOLING = re.compile(r"\b(?:scan(?:s|ners?|ning)?|bots?|scripts?|scripted|tools?|tooling|automat\w+|fuzz\w*|burp|nessus|nuclei|sqlmap|ffuf|"
                      r"acunetix|nikto|dirbuster|gobuster|zap)\b", re.I)
_UNWELCOME = re.compile(r"\b(?:hands off|ban(?:s|ned)?|blocked|disqualif\w+|tolerat\w+|frowned|unwelcome|suspen\w+|revok\w+|refus\w+|by hand)\b", re.I)
# Permission that somebody still has to give.
_CONDITION = re.compile(r"\b(?:approv\w+|consent|permission|authori[sz]ation|prior|beforehand|in advance|ahead of time|before (?:you|any|start\w*|running|using)|"
                        r"ask (?:us|first)|contact (?:us|the)|white-?list\w*|allow-?list\w*|notify|inform us|let us know|coordinate\w*|register your)\b", re.I)
_NOT_NOW = re.compile(r"\b(?:program(?:me)?|testing|bounty|engagement|we)\b[^.]{0,80}\b(?:paused|suspended|on hold|closed|frozen|ended|discontinued|retired|"
                      r"not (?:currently |yet )?(?:active|accepting|open|running|live))\b|\buntil further notice\b|\b(?:change|code|release|holiday) freeze\b", re.I)
_LISTED_ONLY = re.compile(r"\bnothing else\b|\bonly (?:these|those|the (?:following|above|listed))\b|\b(?:everything|anything|all) (?:else|other)\b[^.]{0,80}\b(?:out|not)\b|"
                          r"\bnot (?:explicitly )?listed\b", re.I)
_HOURS = re.compile(r"\b\d{1,2}(?:[:.]\d\d)?\s?(?:am|pm|h|hrs|o'clock)?\s?(?:-|\u2013|\u2014|to|and|until|till|through)\s?\d{1,2}(?:[:.]\d\d\s?(?:am|pm|h)?|\s?(?:am|pm|h|hrs|o'clock))(?![\w.])|"
                    r"\b(?:office|business|working|night|peak|off-peak) hours\b|\bat night\b|\bovernight\b", re.I)
_NUMBER = r"(\d{1,5}(?:\.\d{1,3})?|one|two|three|four|five|six|ten|fifteen|twenty|thirty|sixty|a|an)"
_WORTH = {"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "ten": 10, "fifteen": 15, "twenty": 20, "thirty": 30, "sixty": 60}
_GAP = re.compile(rf"\b{_NUMBER}[ -](?:full )?(ms|milliseconds?|s|secs?|seconds?|minutes?|mins?)\b[^.]{{0,40}}\b(?:between|after|delay|pause|wait|apart|gap)\b|"
                  rf"\b(?:delay|pause|wait|sleep|gap)\b[^.]{{0,40}}?\b{_NUMBER}[ -](?:full )?(ms|milliseconds?|s|secs?|seconds?|minutes?|mins?)\b", re.I)
_PARALLEL = re.compile(rf"\b{_NUMBER} (?:\w+ )?(?:concurrent|parallel|simultaneous|open)\b|\b(?:concurren\w+|parallel\w*|simultaneous\w*|threads?)\b[^.]{{0,30}}?\b{_NUMBER}\b"
                       rf"|\b{_NUMBER} (?:threads?|workers?)\b|\bsingle[- ]thread\w*|\b(?:no|not|avoid|without)\b[^.]{{0,30}}\b(?:concurrent|parallel|simultaneous|multi-?thread\w*)", re.I)
# "Subdomains starting with dev-", "dev-*.example.com": hosts that no wildcard rule can say.
_NAME_PATTERN = re.compile(r"\b(?:sub-?domains?|hosts?|domains?|anything|everything|names?)\b[^.]{0,40}\b(?:start\w*|begin\w*|end\w*|contain\w*|prefix\w*|suffix\w*|includ\w* the word)\b|"
                           r"(?<![\w.*-])(?:[a-z0-9]+-\*|\*[a-z0-9-]+|[a-z0-9-]+\*)(?:\.[a-z0-9-]+)+", re.I)
_BELOW = re.compile(r"(?<![\w*.])\.((?:[a-z0-9-]{1,63}\.){1,8}[a-z][a-z0-9-]{1,62})(?![\w-])", re.I)        # "ending in .corp.example.com"
_TIMED = re.compile(r"\b(?:dos|ddos|denial of service|load[- ]?test\w*|stress[- ]?test\w*|time[- ]based|sleep\w*|slow queries|heavy load)\b", re.I)
AT_ONCE = 4                                       # requests that a hunt has in flight at most (``hunt.Options.workers``)
_ENGLISH = frozenset("the a an to of is are be not no and or in on at you we our your must may can do for with this that if any all by from as it".split())


def _foreign(line: str) -> bool:
    """A line in another language or script: a rule in it would go unread."""
    if line.isascii() and not _FOREIGN.search(line):
        return False
    letters = [c for c in line if c.isalpha()]
    marked = sum(ord(c) > 0x24F for c in letters)
    return bool(_FOREIGN.search(line)) or marked >= 4 or len(letters) >= 20 and sum(ord(c) > 0xBF for c in letters) > len(letters) * 0.12


def _paths(lines: list, sections: list) -> tuple:
    """``(deny_paths, entries that could not be read)``: every path or host/path on a line that forbids, under a
    heading that forbids, or in the list after a sentence that forbids and ends with a colon."""
    headings = {s.line: (s.category == "out_of_scope" or bool(_FORBIDS.search(s.title)), s.style == "colon") for s in sections}
    out, bad, section, listed, before = [], [], False, False, ""
    for number, line in enumerate(lines, 1):
        if number in headings:
            closes, caption = headings[number]                  # a caption ("... are out of scope:") ends with its list
            section, before = closes and not caption, ""
        if not line.strip():
            before = ""
            continue
        if _HEADING.fullmatch(line):                            # pasted without the blank line or the colon that shows a heading
            section, listed, before = True, True, ""
            continue
        item = bool(_ITEM.match(line))
        whole = line if item else f"{before} {line}"            # a wrapped sentence
        forbids = bool(_FORBIDS.search(whole) or _LEAVE.search(whole))
        if section or forbids or listed and item:
            for host, path in _TARGET.findall(line):
                try:
                    out.append(_deny(host + (path.rstrip(".") or "/")))
                except ValueError:
                    bad.append(host + path)
        if not item:
            listed = forbids and line.rstrip(" *_").endswith(":") or number in headings and all(headings[number])
        before = line[-MAX_SENTENCE:]
    return out, bad


def with_policy(rules: Rules, text: str) -> Rules:
    """``rules`` tightened by the program's policy text. Never wider than ``rules``. What the text may say but
    this cannot read (another language, lines too long, days of the week) is a blocker, not a guess."""
    from ..reportkit.program_policy import _prepare, parse_policy
    text = re.sub(r"\bhxxp", "http", re.sub(r"\[(\.|:|dot)\]|\((?:\.|dot)\)", lambda m: ":" if m[1] == ":" else ".", text), flags=re.I)    # mail[.]example[.]com
    policy = parse_policy(text)
    lines = _prepare(text, [])[0]                     # the same line numbers as policy.sections
    blockers, notes = list(rules.blockers), list(rules.notes)
    exclude, deny = list(rules.exclude), list(rules.deny_paths)
    take_out = "then take that line out of the text"

    rate = rules.rate
    stated = min((r.requests_per_second for r in policy.rate_limits), default=None)
    sure = policy.max_requests_per_second is not None
    if stated is not None:
        rate = max(0.01, min(rate, stated))
        notes.append(f"the program states at most {stated:g} requests per second" if sure
                     else "the program mentions a request rate without a clear limit: check it")
        if stated < 0.01:
            blockers.append(f"the program states {stated:g} requests per second, slower than Auto can work")

    sentences = [s for line in lines for s in re.split(r"(?<=[.!?;])\s+", line) if s]
    automation = rules.automation
    robots = [s for s in sentences if len(s) <= MAX_SENTENCE and not _ABOUT_REPORTS.search(s)
              and _ROBOT.search(s) and _FORBIDS.search(s)
              or len(s) <= MAX_SENTENCE and _BY_HAND.search(s) and not re.search(r"\b(?:report|submi|finding)", s, re.I)]
    if policy.automation_allowed == "no" or any(r.stance == "forbidden" for r in policy.automation) or robots:
        automation = "forbidden"
    elif policy.automation_allowed == "yes" and automation == "unknown":
        automation = "allowed"
    for rule_ in policy.automation:
        where = [h.lower() for h in _HOST.findall(rule_.sentence)]
        if rule_.stance == "allowed" and where and not all(any(covers(w, r) for w in where) for r in rules.include):
            blockers.append(f"the text allows tools on {', '.join(where[:5])}: name only that in the scope")
    if any(r.startswith("*.") for r in rules.include) and any(_LISTED_ONLY.search(s) for s in sentences):
        blockers.append(f"the program limits testing to the hosts it lists, your scope has a wildcard: name only those hosts, {take_out}")
    questions, pause = _open_questions(sentences, policy, automation)
    blockers += [f"{q}, {take_out}" for q in questions]
    if pause and rate > 1 / pause:
        rate = max(0.01, 1 / pause)
        notes.append(f"the program asks for {pause:g} seconds between requests")
    notes += [f"about automation: {s}" for s in (*(r.sentence for r in policy.automation[:5]), *robots[:3])]

    for sentence in sentences:
        named = [h.lower() for h in _HOST.findall(sentence)] if len(sentence) <= MAX_LINE else []
        only = named and (_ONLY.search(sentence) or _NOTHING_BUT.search(sentence))
        if named and not only and (but := _EXCEPT.search(sentence)):
            exclude += [h.lower() for h in _HOST.findall(sentence[but.end():])
                        if not any(r.startswith("*.") and (r == h.lower() or matches(r[2:], h.lower())) for r in rules.include)]
        if only and not all(any(r == n or matches(r.removeprefix("*."), n) for n in named) for r in rules.include):
            blockers.append("the program limits testing to " + ", ".join(named[:5]) + ": name only that in the scope")
        if _LEAVE.search(sentence) or _FORBIDS.search(sentence):
            exclude += ["*." + b.lower() for b in _BELOW.findall(sentence)]
            if named and not only and _LEAVE.search(sentence):   # "us.example.com has its own program"
                blockers += [f"the text says that {h} is not theirs or is to be left alone, and it is in your scope: exclude it, or settle it, {take_out}"
                             for h in named if h in rules.include and f"{h}/" not in sentence.lower()]
                exclude += [h for h in named if h not in rules.include and f"{h}/" not in sentence.lower()
                            and not any(r.startswith("*.") and matches(r[2:], h) for r in rules.include)]
    for asset in policy.out_of_scope_assets:
        name = asset.identifier.lower()
        if _NOTHING_BUT.search(asset.sentence):
            continue
        if asset.asset_type in ("domain", "wildcard", "ip"):
            try:
                Scope([name], [], [443])
                exclude.append(name)
            except ValueError:
                blockers.append(f"out-of-scope entry {name[:100]!r} could not be read: exclude the hosts it covers, {take_out}")
        elif asset.asset_type == "cidr":
            hosts, public = _in_network(name, rules.include)
            exclude += hosts
            if public:
                blockers.append(f"out-of-scope network {name[:100]}: exclude the hosts that are in it, {take_out}")
        elif asset.asset_type == "url" or "://" in name or "/" in name and "." in name.split("/")[0]:
            try:
                deny.append(_deny(asset.identifier))
            except ValueError:
                blockers.append(f"out-of-scope entry {name[:100]!r} could not be read: add it to deny_paths, {take_out}")
    for asset in policy.unclear_assets:                # named next to a restriction: left alone unless the operator named it
        name = asset.identifier.lower()
        if asset.asset_type in ("domain", "wildcard", "ip") and not (_ONLY.search(asset.sentence) or _NOTHING_BUT.search(asset.sentence)):
            try:
                name = rule(name)
            except ValueError:
                continue
            if not any(r == name or matches(r.removeprefix("*."), name) for r in rules.include):
                exclude.append(name)
                notes.append(f"{name} is left out, the text is unclear about it: {asset.sentence}")
            elif name in rules.include and not name.startswith("*.") and name not in exclude and _FORBIDS.search(asset.sentence):
                blockers.append(f"the text restricts {name}, which is in your scope: exclude it, or settle it, {take_out}")
    whole = []
    for name in exclude:                               # a word that only looked like a host must not lose the others
        try:
            whole.append(rule(name))
        except ValueError:
            blockers.append(f"{name[:100]!r} could not be read: exclude the hosts it covers, {take_out}")
    exclude = whole
    found, unread = _paths(lines, policy.sections)
    deny += found
    blockers += [f"excluded path {p[:100]!r} could not be read: add it to deny_paths, {take_out}" for p in unread[:10]]

    checks = list(rules.deny_checks)
    for technique, closed in _TECHNIQUE_CHECKS.items():
        item = policy.technique(technique)
        if item is not None and item.status == "prohibited":
            checks += closed
    if any(_TIMED.search(s) and (_FORBIDS.search(s) or _LEAVE.search(s)) for s in sentences if len(s) <= MAX_SENTENCE):
        checks += _TECHNIQUE_CHECKS["denial_of_service"]
    given = {k.lower() for k, _ in rules.headers}
    wanted = []
    for ident in policy.required_identifiers:
        if ident.kind in ("header", "user-agent"):
            wanted.append("User-Agent" if ident.kind == "user-agent" else ident.name)
        else:
            notes.append(f"the program asks for an identifier: {ident.sentence}")
    for s in sentences:
        if len(s) <= MAX_SENTENCE and _ASKS_HEADER.search(s) and not any(rx.search(s) for rx in (_FORBIDS, _NOT_ASKED)):
            agent = ["User-Agent"] if re.search(r"\buser[- ]?agent\b", s, re.I) else []
            wanted += re.findall(r"(?<![\w-])X-[A-Za-z0-9-]{1,60}", s) or agent or [""]
    for name in dict.fromkeys(wanted):
        if name.lower() not in given if name else not given:
            blockers.append(f"the program asks for the header {name}: give it with your own value" if name
                            else "the program seems to ask for a header: give it with your own value")
    if (policy.testing_windows or any(_HOURS.search(s) and _SAYS_TESTING.search(s) for s in sentences if len(s) <= MAX_SENTENCE)) and rules.window is None:
        blockers.append("the program names a testing window: set window (UTC) in the profile")
    if any(_DAYS.search(w.sentence) for w in policy.testing_windows):
        blockers.append(f"the program names days for testing: make sure that today is one, {take_out}")
    if policy.truncated or any("list is capped" in w for w in policy.warnings):
        blockers.append("the policy text was not read completely: shorten it to the rules and the scope")
    elif any(len(s) > MAX_SENTENCE for s in sentences) or any(len(line) > MAX_LINE for line in lines):
        blockers.append("a line of the policy text is too long to read safely: break it into sentences")
    strange = next((i for i, line in enumerate(lines, 1) if _foreign(line)), 0)
    words = [w for line in lines if len(w6 := re.findall(r"(?<![\w.])[a-z']+(?![\w.])", line.lower())) >= 6 for w in w6]
    if strange or len(words) >= 20 and sum(w in _ENGLISH for w in words) < len(words) * 0.08:
        blockers.append((f"line {strange} of " if strange else "") + "the policy text is not in English and was not understood: "
                        "paste an English translation")
    notes += [f"not understood, read it yourself: {t.sentence}" for t in policy.unparsed[:10]]
    return replace(rules, rate=rate, automation=automation, exclude=tuple(dict.fromkeys(exclude)),
                   deny_paths=tuple(dict.fromkeys(deny)), deny_checks=tuple(dict.fromkeys(checks)),
                   blockers=tuple(dict.fromkeys(blockers)), notes=tuple(dict.fromkeys(n[:400] for n in notes))[:60])


_SAYS_TESTING = re.compile(r"\b(?:test\w*|scan\w*|automat\w+|tools?|traffic|requests?)\b", re.I)


def _open_questions(sentences: list, policy, automation: str) -> tuple:
    """``(what the operator has to settle, seconds the text wants between two requests)``. Words that RAVEN cannot turn into a
    limit close Auto until somebody who read them says so."""
    out, pause = [], 0.0
    rated = {r.sentence for r in policy.rate_limits}            # "limit scanning to 3 requests per second" was understood
    unsure = {r.sentence for r in policy.automation if r.stance == "unclear" and r.sentence not in rated and not any(q.startswith("about reports") for q in r.qualifiers)}
    for s in sentences:
        if len(s) > MAX_SENTENCE:
            continue
        said = repr(s[:160])
        tools = bool(_TOOLING.search(s)) and not _ABOUT_REPORTS.search(s)
        if automation != "forbidden" and (tools and (_UNWELCOME.search(s) or _FORBIDS.search(s)) or any(s in u or u in s for u in unsure)):
            out.append(f"the text about tools does not clearly allow them: {said}: ask the program, or settle it")
        elif (tools or _SAYS_TESTING.search(s)) and not _ABOUT_REPORTS.search(s) and _CONDITION.search(s):
            out.append(f"the program wants to be asked or told before you test: {said}: when that is done")
        if _NOT_NOW.search(s):
            out.append(f"the program may be closed at the moment: {said}: make sure that it is open")
        if _NAME_PATTERN.search(s) and (_FORBIDS.search(s) or _LEAVE.search(s)):
            out.append(f"the text leaves out hosts by a part of their name: {said}: exclude those hosts")
        if m := _PARALLEL.search(s):
            most = next((float(_WORTH.get(g.lower(), 0) or g) for g in m.groups() if g), 0.0)
            if most < AT_ONCE:
                out.append(f"the program limits how many requests may run at once: {said}: a hunt has up to {AT_ONCE} under way, so lower --rate")
        if re.search(r"\b(?:handful|few|couple|minimum|sparing\w*|slowly)\b[^.]{0,40}\b(?:requests?|calls?|per|a|each|every) ?(?:second|minute|hour)?\b", s, re.I) \
                and re.search(r"requests?|calls?|traffic|per (?:second|minute|hour)", s, re.I) and s not in rated:
            out.append(f"the program asks for little traffic without a number: {said}: set --rate")
        for m in _GAP.finditer(s) if re.search(r"request|call|hit|test|scan", s, re.I) else ():
            number, unit = (m[1], m[2]) if m[1] else (m[3], m[4])
            value = float(_WORTH.get(number.lower(), 0) or number)
            pause = max(pause, value / 1000 if unit.lower().startswith(("ms", "milli")) else value * 60 if unit.lower().startswith("m") else value)
    return out, pause


def _in_network(name: str, include: tuple) -> tuple:
    """``(addresses of the scope in it, is it a public network while the scope has names)``."""
    try:
        net = ipaddress.ip_network(name.strip().replace("[", "").replace("]", ""), strict=False)
    except ValueError:
        return [], True
    hosts, names = [], False
    for host in include:
        try:
            ip = ipaddress.ip_address(host)
            hosts += [host] if ip.version == net.version and ip in net else []
        except ValueError:
            names = True
    return hosts, names and net.is_global
