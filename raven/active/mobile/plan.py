"""One test card per component another party can reach. Commands are text for the operator's own device and test account.

Nothing here runs a command. A card says who reaches the component, which inputs its code reads, what to type, what a
positive result looks like and what does not count, so that "nothing found" means a card was worked through.
"""
from __future__ import annotations

import re
import shlex
from urllib.parse import quote

_EXAMPLE = "/:?=&%.-_~"
_KEY = re.compile(r"[\w.-]{1,120}\Z", re.ASCII)
_FLAGS = {"string": ("--es", "raven-test"), "int": ("--ei", "1"), "long": ("--el", "1"), "boolean": ("--ez", "true"), "float": ("--ef", "1.5")}
MAX_CARDS = 500
_LOOK = {
    "activity": ("a screen that should need a login or the app's PIN opens, or an action runs without a question",
                 "the login screen, the start screen or an error opens; a crash alone is not a security result"),
    "service": ("logcat or the account shows that the action ran", "Permission Denial, or the service ignores the input"),
    "receiver": ("the app's state changes: a setting, a login, a stored address", "no reaction, or a Permission Denial in logcat"),
    "provider": ("rows or file content of your own test account are returned", "Permission Denial, no rows, or only public data"),
}
_WHAT = {
    "mobile.webview.intent-url": "give a page of your own as the address and watch which request reaches it",
    "mobile.webview.js-bridge": "check whether a page of your own can call the listed methods",
    "mobile.webview.script-injection": "give a harmless text with a quote in it and see whether the page breaks",
    "mobile.intent.redirection": "send an Intent for a screen of this app that is not exported (a small test app is needed: am cannot nest Intents)",
    "mobile.intent.result-echo": "start it for a result from a small test app with a grant flag and a content address of this app",
    "mobile.storage.path-traversal": "use a name with ../ that points at a file of your own test data",
    "mobile.sql.concatenation": "put a single quote into the value and look for an SQL error in logcat",
}


def link_example(pattern: str) -> str:
    """A concrete address for a deep-link pattern, limited to characters no shell interprets."""
    text = re.sub(r"\.?\*", "raven-test", pattern.replace("://*", "://raven-test", 1))
    return quote(re.sub(r"[\\()\[\]{}|^$+]", "", text), safe=_EXAMPLE)


def target(manifest, name: str) -> str:
    """``package/class`` for ``-n``, or nothing when a name holds a character that does not belong there."""
    ok = re.fullmatch(r"[\w.]+", manifest.package, re.A) and re.fullmatch(r"[\w.$]+", name, re.A)
    return f"{manifest.package}/{name}".replace("$", "\\$") if ok else ""


def shell(command: str) -> str:
    return "adb shell " + shlex.quote(command)


def view_command(pattern: str, where: str, query: str = "") -> str:
    url = link_example(pattern)
    if query:
        url += ("&" if "?" in url else "?") + query
    return shell(f'am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d "{url}" -n {where}')


def adb_commands(manifest, links: list) -> tuple:
    """``adb`` commands that open each reachable entry point on the operator's own device."""
    by_link, plain = {}, []
    for row in links:
        where = target(manifest, row["component"])
        if where and row["exported"] and row["kind"] != "content-handler":
            by_link[(row["pattern"], row["component"])] = view_command(row["pattern"], where)
    for c in manifest.components:
        where = target(manifest, c.name)
        if not where or not c.is_exported or manifest.guard_of(c).get("launch"):
            continue
        if c.kind in ("activity", "activity-alias"):
            plain.append(shell(f"am start -W -n {where}"))
        elif c.kind == "provider":
            plain += [shell(f"content query --uri content://{a}/") for a in c.authorities if re.fullmatch(r"[\w.-]+", a, re.A)]
    return by_link, plain[:500]


def _extras(extras: dict) -> tuple:
    """Flags for ``am`` and the names it cannot send."""
    flags, rest = [], []
    for key, kind in sorted(extras.items()):
        if kind in _FLAGS and _KEY.match(key):
            flags.append(f"{_FLAGS[kind][0]} {key} {_FLAGS[kind][1]}")
        else:
            rest.append(f"{key} ({kind or 'whole Intent'})")
    return flags[:30], rest[:30]


def _guards(manifest, component) -> tuple:
    """Permissions of the component and whether another app can get them: by asking, or by declaring a name nobody did."""
    levels = {p.name: p.base_level for p in manifest.custom_permissions}
    needed = {k: v for k, v in manifest.guard_of(component).items() if v}
    weak = all(levels.get(p, "signature" if p.startswith(("android.", "com.android.", "com.google.android.")) else "undeclared")
               in ("normal", "dangerous", "undeclared") for p in needed.values())
    return needed, weak


def closed_by_permission(manifest, component) -> bool:
    """Only holders of a permission that other apps cannot get reach the component, whichever way they call it."""
    needed, weak = _guards(manifest, component)
    return bool(needed) and not weak and (component.kind != "provider" or len(needed) == 2)


def test_plan(manifest, links: list, flow, findings: list, library=lambda name: False) -> tuple:
    """``(cards, number left out)``, the components with a code lead first."""
    leads: dict = {}
    for f in findings:
        for name in {f.url.split("/")[3], f.detail.get("source_class", "")} - {""} if f.url.count("/") >= 3 else ():
            leads.setdefault(name.replace("%24", "$").split("$", 1)[0], {})[f.check_id] = None
    cards = []
    for c in manifest.components:
        if not c.is_exported or library(c.name):
            continue
        needed, weak = _guards(manifest, c)
        closed = closed_by_permission(manifest, c)
        kind = "activity" if c.kind == "activity-alias" else c.kind
        code = c.target_activity if c.kind == "activity-alias" and c.target_activity else c.name
        extras, queries = dict(flow.extras.get(code, {})), sorted(flow.queries.get(code, {}))
        flags, rest = _extras(extras)
        where, commands = target(manifest, c.name), []
        mine = [r for r in links if r["component"] == c.name and r["exported"] and r["kind"] != "content-handler"]
        if where and not closed:
            if kind == "activity":
                commands.append(shell(" ".join([f"am start -W -n {where}", *flags])))
                query = "&".join(f"{q}=raven-test" for q in queries if _KEY.match(q))
                commands += [view_command(r["pattern"], where, query) for r in mine[:5]]
            elif kind == "service":
                commands.append(shell(" ".join([f"am startservice -n {where}", *flags])))
            elif kind == "receiver":
                actions = list(dict.fromkeys(a for f in c.intent_filters for a in f.actions if _KEY.match(a) and not a.startswith("android.")))
                commands += [shell(" ".join([f"am broadcast -n {where}", *(["-a " + a] if a else []), *flags])) for a in (actions or [""])[:5]]
            else:
                for a in [a for a in c.authorities if _KEY.match(a)][:5]:
                    commands.append(shell(f"content query --uri content://{a}/"))
                    if "mobile.storage.path-traversal" in leads.get(c.name, ()):
                        commands.append(shell(f"content read --uri content://{a}/..%2F..%2Fraven-test.txt"))
        found = sorted(leads.get(c.name, {}))
        good, bad = _LOOK[kind]
        browsable = [r for r in mine if r["browsable"]]
        cards.append({
            "component": c.name, "kind": c.kind,
            "reached_by": "nobody without the permission" if closed else
            "a web page or any app" if browsable and not needed else "an app that asks for the permission" if needed else "any installed app",
            "guard": needed, "guard_is_weak": bool(needed) and weak, "why_exported": c.exported_reason,
            "extras": {k: v or "unknown" for k, v in sorted(extras.items())[:100]}, "query_names": queries[:100],
            "links": [r["pattern"] for r in mine[:20]], "leads": found, "commands": commands,
            "not_possible_with_am": rest, "steps": [_WHAT[f] for f in found if f in _WHAT],
            "positive": good, "not_a_finding": bad, "may_change_state": kind in ("service", "receiver"),
            "needs_device": not closed, "result": "closed by the permission" if closed else "not tested",
        })
    cards.sort(key=lambda card: (not card["needs_device"], not card["leads"], not card["reached_by"].startswith("a web page"),
                                 {"provider": 0, "service": 1, "receiver": 2}.get(card["kind"], 3), card["component"]))
    return cards[:MAX_CARDS], max(0, len(cards) - MAX_CARDS)
