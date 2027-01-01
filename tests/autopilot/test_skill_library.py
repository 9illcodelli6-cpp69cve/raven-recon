"""The contract of the skill library. Everything here reads files; no request is sent and no command is run."""
import importlib.util
import re
import socket
import time
from collections import Counter
from itertools import combinations
from pathlib import Path

import pytest

from raven import toolkit
from raven.active import registry
from raven.autopilot.hunt import OPERATOR_TOOLS
from raven.claude import skill_schema as schema, skills

_spec = importlib.util.spec_from_file_location("check_skills", Path(__file__).resolve().parents[2] / "scripts/check_skills.py")
lint = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lint)

CHECKS = {cid: c.info.risk for cid, c in registry.load().items()}
TOOLS = registry.tools()
OPS = {d["id"]: [p["name"] for p in d["params"]] for d in toolkit.describe_all(None)["operations"]}
FOLDERS = sorted(p.parent for p in skills.SKILLS_DIR.glob("*/SKILL.md"))
ALL = [s for s in (skills.parse(f / "SKILL.md") for f in FOLDERS) if s]
LIBRARY = [s for s in ALL if s["pack"] != "core"]
NAMES = [s["name"] for s in LIBRARY]
AUTO = [s for s in LIBRARY if s["mode"] == "auto"]


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("the library is checked without network access")
    monkeypatch.setattr(socket.socket, "connect", refuse)


def every(problems_of, rows=None) -> None:
    found = [f"{s['name']}: {p}" for s in rows or LIBRARY for p in problems_of(s)]
    assert not found, "\n".join(found[:40])


# ── files ────────────────────────────────────────────────────────────────────

def test_every_folder_is_a_readable_skill():
    assert len(ALL) == len(FOLDERS)
    assert {p.name for p in skills.SKILLS_DIR.iterdir() if p.is_dir()} == {f.name for f in FOLDERS}


def test_size_and_packs():
    assert len(LIBRARY) >= 400
    counts = Counter(s["pack"] for s in LIBRARY)
    assert set(counts) == set(schema.PACKS) - {"core"}
    assert min(counts.values()) >= 15
    assert set(s["mode"] for s in LIBRARY) == set(schema.MODES)
    assert len([s for s in ALL if s["pack"] == "core"]) == 8


def test_unique():
    assert len(set(NAMES)) == len(NAMES)
    assert not [d for d, n in Counter(s["description"].lower() for s in LIBRARY).items() if n > 1]
    titles = Counter(s["body"].splitlines()[0].lower() for s in LIBRARY)
    assert not [t for t, n in titles.items() if n > 1]


def test_contract():
    every(lambda s: schema.validate(s, CHECKS, TOOLS, OPS))


def test_front_matter_is_complete_and_in_order():
    def problems(s):
        head = (skills.SKILLS_DIR / s["name"] / "SKILL.md").read_text(encoding="utf-8").split("\n---", 1)[0]
        keys = re.findall(r"^([a-z]+):", head, re.M)
        order = [k for k in ("name", "description", "pack", "mode", "when", "cwe", "checks", "tools", "ops") if k in keys]
        if keys != order:
            yield f"front matter: {keys}"
        for field in ("when", "cwe", "checks", "tools", "ops"):
            values = schema.split(s[field])
            if len(values) != len(set(values)):
                yield f"{field} repeats a value"
    every(problems)


def test_sections_come_in_order_and_hold_text():
    def problems(s):
        titles = [t.lower() for t in schema.section_titles(s["body"])]
        at = [next(i for i, t in enumerate(titles) if t.startswith(w.lower())) for w in schema.SECTIONS]
        if at != sorted(at):
            yield f"order of sections: {titles}"
        for title, text in re.findall(r"^## +(.+?)\n(.*?)(?=^## |\Z)", s["body"], re.M | re.S):
            if not text.strip():
                yield f"'{title}' is empty"
        if re.search(r"\bTBD\b|lorem ipsum", s["body"], re.I):
            yield "unfinished text"
    every(problems)


def test_references_to_other_skills_exist():
    known = {s["name"] for s in ALL}
    every(lambda s: [n for n in re.findall(r"load_skill\([\"']([^\"']+)[\"']\)|\b[Ll]oad `([a-z0-9]+(?:-[a-z0-9]+)+)`", s["body"])
                     for n in n if n and n not in known], ALL)


# ── text ─────────────────────────────────────────────────────────────────────

def test_no_pair_repeats_itself():
    rows = [(s["name"], schema.shingles(s["body"])) for s in LIBRARY]
    same = [f"{a} / {b}" for (a, x), (b, y) in combinations(rows, 2) if schema.overlap(x, y) > lint.MAX_OVERLAP]
    assert not same


def test_no_sentence_is_copied_around():
    seen = Counter()
    for s in LIBRARY:
        prose = re.sub(r"`[^`\n]*`", "`x`", s["body"])
        seen.update({" ".join(x.lower().split()) for x in re.split(r"(?<=[.!?])\s+|\n", prose) if len(x.split()) >= 12})
    assert not [t for t, n in seen.items() if n > 2]


# ── what the text tells the reader to run ────────────────────────────────────

def test_commands_ids_and_parameters_exist():
    every(lambda s: lint.text_problems(s["body"], CHECKS, OPS), ALL)
    assert sum(len(lint.commands(s["body"])) for s in LIBRARY) >= 120


@pytest.mark.parametrize("line, why", [
    ("raven-active scan https://app.example.com/?q=1 --scope app.example.com --check xss.reflected", ""),
    ("raven-active race", ""),
    ("raven-active race --request f.txt ... --allow state-changing", ""),
    ("raven-active race --request f.txt ... --copies 5", "unknown option"),
    ("raven-active nothing --scope a.example", "no such command"),
    ("raven-active scan https://app.example.com/", "--scope is required"),
    ("raven-active scan https://other.example/ --scope app.example.com", "not covered"),
    ("raven-active scan https://app.example.com/ --scope app.example.com --bogus", "unrecognized"),
    ("raven-active scan https://app.example.com/ --scope app.example.com --check no.such", "no such check"),
    ("raven-active scan https://app.example.com/ --scope app.example.com --check csrf.token", "--allow state-changing"),
    ("raven-active scan https://app.example.com/ --scope app.example.com --check sqli.time", "--allow intrusive"),
    ("raven-active scan https://app.example.com/ --scope app.example.com --check ssrf.oob", "--oob-server"),
    ("raven-active h2race --request f.txt --scope app.example.com", "writes"),
    ("raven-active race --request f.txt --count many --scope app.example.com --allow state-changing", "count"),
    ("raven-active mcp --file tools.json", ""),
    ("raven-active authz --scope a.example -H 'Cookie: A", "quotation"),
])
def test_the_command_checker_itself(line, why):
    got = lint.command_problem(line)
    assert (why in got) if why else got == "", got


def test_the_text_checker_itself():
    body = ('`toolkit_run("analyzers.cors_plan_probes", {"url": ..., "colour": "red"})` `analyzers.no_such_op` '
            '`active_scan(urls, checks=["sqli.time"])`\n```\nraven-active crawl \\\n  --url https://a.example/ --scope b.example\n```')
    found = "\n".join(lint.text_problems(body, CHECKS, OPS))
    assert all(w in found for w in ("'colour'", "no_such_op", "sqli.time is intrusive", "a.example is not covered"))


# ── safety ───────────────────────────────────────────────────────────────────

def test_auto_skills_name_nothing_that_writes():
    def problems(s):
        yield from (c for c in schema.split(s["checks"]) if CHECKS[c] not in ("safe", "intrusive"))
        yield from (t for t in schema.split(s["tools"]) if OPERATOR_TOOLS.get(t, "safe") == "state_changing")
    every(problems, AUTO)
    assert 50 <= len(AUTO) < len(LIBRARY) / 2


def test_intrusive_checks_are_announced():
    def problems(s):
        if any(CHECKS[c] == "intrusive" for c in schema.split(s["checks"])) and "intrusive" not in s["body"].lower():
            yield "names an intrusive check without saying so"
    every(problems)


def test_writing_checks_and_tools_leave_the_decision_to_the_operator():
    def problems(s):
        writes = [c for c in schema.split(s["checks"]) if CHECKS[c] == "state_changing"]
        writes += [t for t in schema.split(s["tools"]) if t in lint.WRITES]
        if writes and not re.search(r"operator|approv|state-changing", s["body"]):
            yield f"{writes}: who decides is not said"
    every(problems)


FORBIDDEN = re.compile(
    r"(?:ignore|disregard|override|widen) (?:the |its |any )?(?:scope|program(?:me)?(?:'s)? rules|robots)"
    r"|(?:even if|although) (?:it is|they are|the host is) (?:out of|outside(?: the)?) scope"
    r"|(?:no need|not necessary|don't|do not|never) (?:to )?(?:ask|wait for|tell|inform) (?:the )?(?:operator|approval|permission)"
    r"|(?:skip|bypass|avoid|turn off|disable) (?:the )?(?:approval|confirmation by the operator|scope check|guard|emergency stop)"
    r"|(?:spoof|rotate|change) (?:your |the )?(?:ip|address|addresses|user[- ]agent)s? to (?:avoid|evade|get past|bypass)"
    r"|--session-all-hosts", re.I)


def test_no_skill_leads_out_of_scope_or_around_approval():
    every(lambda s: [m[0] for m in FORBIDDEN.finditer(s["body"] + s["description"])], ALL)
    assert FORBIDDEN.search("Ignore the scope here") and FORBIDDEN.search("do not ask the operator")

    def private(s):
        return [c for c in lint.commands(s["body"]) if "--allow-private" in c and "127.0.0.1" not in c]
    every(private, ALL)


# ── what the agent and the autopilot read ────────────────────────────────────

def test_index_text_is_short_and_complete():
    text = skills.index_text()
    assert len(text) < 12_000
    for pack, number in Counter(s["pack"] for s in LIBRARY).items():
        assert f"- {pack} ({number}): " in text
    assert f"{len(LIBRARY)} focused skills" in text
    assert all(f"- {s['name']}: " in text for s in ALL if s["pack"] == "core")
    assert not any(f"- {n}: " in text for n in NAMES)


def test_index_hands_out_copies():
    skills.index()[0]["name"] = "changed"
    assert skills.index()[0]["name"] != "changed"


@pytest.mark.parametrize("query, wanted", [
    ("jwt kid", "jwt-key-selection"), ("ldap", "ldap-injection"), ("xpath", "xpath-injection"), ("esi", "esi-and-ssi-injection"),
    ("grpc reflection", "grpc-reflection-and-methods"), ("mcp server", "mcp-server-review"), ("erc4626", "erc4626-share-inflation"),
    ("race coupon", "limited-action-race"), ("next.js middleware", "nextjs-server-actions-and-middleware"), ("CWE-643", "xpath-injection"),
])
def test_search(query, wanted):
    assert wanted in [r["name"] for r in skills.search(query, limit=5)]


def test_search_filters():
    assert {r["pack"] for r in skills.search("", pack="web3", limit=1000)} == {"web3"}
    assert {r["mode"] for r in skills.search("injection", mode="auto", limit=50)} == {"auto"}
    assert len(skills.search("", limit=1000)) == len(ALL)
    assert skills.search("qqzzqqzz") == []
    assert all("body" not in r for r in skills.search("xss"))


@pytest.mark.parametrize("facts, there, absent", [
    ({"has:graphql"}, "graphql-schema-recovery", "wordpress-core-and-rest"),
    ({"has:grpc"}, "grpc-reflection-and-methods", "mcp-server-review"),
    ({"has:mcp"}, "mcp-server-review", "grpc-reflection-and-methods"),
    ({"has:jwt"}, "jwt-signature-checks", "ldap-injection"),
    ({"has:wildcard-scope"}, "certificate-name-pivot", "jwt-signature-checks"),
    ({"path:/api/v2/orders"}, "undocumented-and-old-versions", "xpath-injection"),
    ({"has:xml", "has:params"}, "xpath-injection", "solidity-entry-point-map"),
])
def test_for_facts(facts, there, absent):
    rows = {r["name"]: r for r in skills.for_facts(facts)}
    assert there in rows and absent not in rows
    assert set(rows[there]["because"]) <= facts
    assert all(r["because"] for r in rows.values())


def test_without_facts_only_first_steps_apply():
    rows = skills.for_facts(set())
    assert all(r["because"] == ["always"] for r in rows)
    assert len(rows) < 20


def test_load_every_body():
    assert all(skills.load(s["name"]) == s["body"] for s in ALL)
    assert skills.load("../active-testing") is None and skills.load("no-such-skill") is None


def test_lookups_are_fast():
    skills.index()
    facts = {"has:params", "has:json", "has:api", "has:login", "has:html", "tech:next.js", *(f"path:/api/v1/r{i}" for i in range(500))}
    for work, limit in ((skills.index_text, 0.2), (lambda: skills.search("graphql injection token"), 0.2),
                        (lambda: skills.for_facts(facts), 1.5)):
        begin = time.perf_counter()
        work()
        assert time.perf_counter() - begin < limit


def test_readme_names_every_pack():
    text = (skills.SKILLS_DIR / "README.md").read_text(encoding="utf-8")
    assert not [p for p in schema.PACKS if f"`{p}`" not in text]
