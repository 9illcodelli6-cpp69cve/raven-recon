"""Audit aids derived from the traces: entry points, roles, write matrix, call graph, trust list
and a Foundry invariant-test skeleton for the operator to complete."""
from __future__ import annotations

import re

from ...analyzers.base import clip
from .detect import Analysis, _names
from .flow import leaves, norm

MAX_EDGES = 160


def access(a: Analysis, t) -> str:
    """Who can call an entry point, in words."""
    labs = a.at(t) - {"lock", "eoa"}
    roles = sorted(x[5:] for x in labs if x.startswith("role:"))
    if roles:
        return ", ".join("only the contract itself" if r == "self" else r for r in roles)
    if any(x.startswith("once:") for x in labs):
        return "anyone, once"
    for key, text in (("sig", "anyone with a valid signature"), ("proof", "anyone with a valid proof"), ("object", "owner of the object or balance"),
                      ("maybe", "anyone (caller checked on some paths)")):
        if any(x.startswith(key) for x in labs):
            return text
    if any(not c.path and c.hard and any(l[0] == "cmp" and l[1] not in ("==", "!=") and "time" in l[2].tags | l[3].tags and (l[2].has("s:") or l[3].has("s:")) for l in leaves(c.cond))
           for c in t.of("check")):
        return "anyone, within a stored time limit"
    return "anyone"


def _value(a: Analysis, t) -> list:
    out = []
    if t.fn.mutability == "payable":
        out.append("receives ether")
    for e, (way, kind, token, src, to, amount) in a.flows(t):
        name = "ether" if kind == "eth" else (token.ref or "/".join(sorted(token.names("p:"))) or e.ttype or "token") if token is not None else "token"
        out.append({"in": "pulls ", "out": "sends ", "move": "moves ", "mint": "mints "}[way] + name)
    return sorted(set(out))


def entry_points(a: Analysis) -> list:
    """One row per public function: who can call it, what it writes, which value moves."""
    rows = []
    for t in (*a.traces, *a.views):
        rows.append({
            "contract": a.c.name, "function": clip(t.fn.signature or t.name, 200), "declared_in": t.owner.name, "file": t.owner.unit.name,
            "line": t.fn.line, "mutability": t.fn.mutability or "nonpayable", "who": access(a, t) if t.mutating else "anyone (view)",
            "reentrancy_guard": bool(a.locks(t)), "writes": sorted({w.id for w in t.of("write")})[:40], "value": _value(a, t),
            "external_calls": sorted({f"{e.ttype or 'address'}.{e.method}" for e in t.of("call") if e.cls != "self"})[:40], "complete": not t.truncated})
    return rows


def roles(a: Analysis) -> list:
    return [{"contract": a.c.name, "role": r, "protects": sorted(set(fs)),
             "set_by": sorted({t.name + ("" if a.guarded(t, w) else f" ({access(a, t)})") for t, w in a.writers.get(r, ())})
             or (["constructor or declaration"] if r in a.m.vars else ["not visible in the source"])} for r, fs in sorted(a.roles.items())]


def write_matrix(a: Analysis) -> dict:
    """variable -> {function: operators}; the constructor is included."""
    out: dict = {}
    for t in (*a.ctors, *a.traces):
        for w in t.of("write"):
            row = out.setdefault(w.id, {})
            ops = set(row.get(t.name, "").split()) | {w.op}
            row[t.name] = " ".join(sorted(ops))
    return dict(sorted(out.items()))


def call_graph(analyses: list) -> str:
    """Mermaid flowchart: entry points, the internal functions they reach and external calls."""
    edges: dict = {}
    styles: dict = {}

    def node(text: str) -> str:
        return styles.setdefault(re.sub(r"[^\w.$ ()]", "", text)[:80], f"n{len(styles)}")
    for a in analyses:
        for t in a.traces:
            first = f"{a.c.name}.{t.name}"
            node(first)
            for e in t.events:
                f = e.frame
                name = first if f.depth == 0 else f"{f.owner.name}.{f.fn.name}"
                if e.kind == "call" and e.cls != "self":
                    edges.setdefault((node(name), node(f"{e.ttype or 'address'}.{e.method} (external)"), "-.->"))
                while f.caller is not None and len(edges) < MAX_EDGES:
                    up = first if f.caller.depth == 0 else f"{f.caller.owner.name}.{f.caller.fn.name}"
                    edges.setdefault((node(up), node(f"{f.owner.name}.{f.fn.name}"), "-->"))
                    f = f.caller
    rows = ["flowchart LR"] + [f'  {i}["{text}"]' for text, i in styles.items()]
    return "\n".join(rows + [f"  {x} {arrow} {y}" for x, y, arrow in list(edges)[:MAX_EDGES]])


def trust(a: Analysis) -> list:
    """External code the contract relies on, and who chooses it."""
    words = {"fixed": "fixed at deployment", "admin": "changed by a privileged function", "user": "chosen by callers", "external": "returned by another contract",
             "unknown": "origin not resolved", "listed": "passed by callers, must match a registered or allow-listed entry (check who may register)"}
    out: dict = {}
    for t in (*a.traces, *a.views):
        for e in t.of("call"):
            if e.cls in ("self", "callback") or e.target.tags == {"sender"}:
                continue
            name = e.target.ref or "/".join(sorted(e.target.names("p:") | e.target.names("i:") | e.target.names("s:"))) or e.ttype or "address"
            control = a.source(e.target, t, e)
            if control == "admin" and e.target.has("p:"):
                control = "listed"
            row = out.setdefault((name, e.ttype), {"contract": a.c.name, "target": name, "type": e.ttype or "address", "methods": set(), "control": control})
            row["methods"].add(e.method)
    rows = [{**r, "methods": sorted(r["methods"]), "control": words[r["control"]]} for _, r in sorted(out.items())]
    missing = sorted({b for c in a.c.linear for b in c.missing})
    unseen = sorted({e.name for t in a.traces for e in t.of("unknown")} | {m.name for t in a.traces for m in t.of("mod_") if not m.known})
    if missing or unseen:
        rows.append({"contract": a.c.name, "target": ", ".join((missing + unseen)[:30]), "type": "source not provided", "methods": [],
                     "control": "behaviour assumed from the name"})
    return rows


# ── invariant skeleton ───────────────────────────────────────────────────────

_IDENT = re.compile(r"[A-Za-z_$][\w$]*$")


def _getter(a: Analysis, sid: str) -> str:
    """Public getter of a state variable: its own, or the usual ERC-20 view."""
    if sid in a.m.vars and a.m.vars[sid][0].visibility == "public":
        return a.m.vars[sid][0].name
    for view in a.views:
        if not view.fn.params or len(view.fn.params) == 1:
            r = view.returned
            if r is not None and r.ref == sid and len(r.keys) == len(view.fn.params):
                return view.name
    return ""


def candidates(a: Analysis) -> list:
    """``{"name", "why", "code"}``; ``code`` is empty when the state has no getter."""
    out, done = [], set()
    for t in a.traces:
        adds = [w for w in t.of("write") if w.op == "+="]
        for m in adds:
            if not m.keys or len(m.keys) > 1 or not m.typ.startswith("uint"):
                continue
            for s in adds:
                shared = {x for x in m.value.tags & s.value.tags if x[:2] in ("p:", "d:") or x == "value"}
                if s.keys or not shared or (m.id, s.id) in done or m.id == s.id:
                    continue
                done.add((m.id, s.id))
                one, total = _getter(a, m.id), _getter(a, s.id)
                out.append({"name": f"sum_{m.id}_equals_{s.id}", "why": f"{t.name}() adds the same amount to {m.id} and {s.id}", "code": [
                    "uint256 sum;", f"for (uint256 i; i < handler.actorCount(); ++i) sum += target.{one}(handler.actors(i));",
                    f'assertEq(sum, target.{total}(), "{m.id} and {s.id} diverged");'] if one and total else []})
        for e, (way, kind, token, _, _, amount) in a.flows(t, "in"):
            for s in adds:
                if s.keys or kind != "token" or not s.value.names("p:") & amount.names("p:") or ("held", s.id) in done:
                    continue
                done.add(("held", s.id))
                asset, total = _getter(a, token.ref) if token.ref and not token.keys else "", _getter(a, s.id)
                out.append({"name": f"assets_cover_{s.id}", "why": f"{t.name}() pulls tokens and adds them to {s.id}", "code": [
                    f'assertGe(IERC20Like(address(target.{asset}())).balanceOf(address(target)), target.{total}(), "insolvent");'] if asset and total else []})
        if t.fn.mutability == "payable":
            for s in adds:
                if not s.keys and "value" in s.value.tags and ("eth", s.id) not in done:
                    done.add(("eth", s.id))
                    total = _getter(a, s.id)
                    out.append({"name": f"ether_covers_{s.id}", "why": f"{t.name}() adds msg.value to {s.id}",
                                "code": [f'assertGe(address(target).balance, target.{total}(), "insolvent");'] if total else []})

    def amount(w, other) -> set:                      # the value of x += y holds x itself and the numbers of casts
        return {x for x in w.value.tags if x[:2] not in ("k:", "a:")} - {"s:" + w.id, "s:" + other.id}

    for t in a.traces:
        adds = [w for w in t.of("write") if w.op == "+=" and w.typ.startswith("uint")]
        for m in adds:
            for s in adds:                                           # position[id][user] against market[id]
                if s.keys and len(m.keys) == len(s.keys) + 1 and [k.tags for k in m.keys[:-1]] == [k.tags for k in s.keys] and (m.id, s.id) not in done \
                        and amount(m, s) == amount(s, m) and any(x.id == s.id and x.op == "-=" for x in (w for o in a.traces for w in o.of("write"))):
                    done.add((m.id, s.id))
                    out.append({"name": f"sum_{m.id}_equals_{s.id}", "why": f"per {len(s.keys)} leading key(s): {t.name}() adds the same amount to {m.id}[...] and {s.id}[...]", "code": []})
        for c in t.of("check"):
            for l in leaves(c.cond):
                if l[0] != "cmp" or l[1] not in ("<=", ">="):
                    continue
                low, high = (l[2], l[3]) if l[1] == "<=" else (l[3], l[2])
                if low.ref and high.ref and low.ref != high.ref and not low.has("p:") | high.has("p:") and low.ref in a.writers and high.ref in a.writers and low.typ[:4] == high.typ[:4] == "uint" \
                        and ("<=", low.ref, high.ref) not in done:
                    done.add(("<=", low.ref, high.ref))
                    one, two = _getter(a, low.ref) if not low.keys else "", _getter(a, high.ref) if not high.keys else ""
                    out.append({"name": f"{low.ref}_at_most_{high.ref}", "why": f"{t.name}() requires {low.ref} <= {high.ref}; it should hold after every call",
                                "code": [f"assertLe(target.{one}(), target.{two}());"] if one and two else []})
    views = {v.name for v in a.views}
    if {"totalAssets", "totalSupply"} <= views | {v.name for v, _ in a.m.vars.values() if v.visibility == "public"}:
        out.append({"name": "share_price_never_falls", "why": "totalAssets / totalSupply exist; only a loss or a fee should lower the ratio (adjust for those)", "code": [
            "uint256 supply = target.totalSupply();", "if (supply == 0) return;", "uint256 price = (target.totalAssets() * 1e27) / supply;",
            'assertGe(price + 1, lastPrice, "share price fell");', "lastPrice = price;"]})
    for sid in sorted(a.writers):
        rows = a.writers[sid]
        var = a.m.vars.get(sid)
        if var and not rows[0][1].keys and all(any(x.startswith("role:") for x in a.at(t, w)) for t, w in rows) and re.match(r"address|u?int|bool|bytes32", norm(var[0].type)):
            got = _getter(a, sid)
            out.append({"name": f"{sid}_unchanged_by_users", "why": f"only {_names(t.name for t, _ in rows)} may change it; the handler never calls those as a user",
                        "code": [f'assertEq(target.{got}(), initial_{sid}, "{sid} changed");'] if got else [], "initial": (norm(var[0].type), sid, got)})
    return [c for c in out if re.fullmatch(r"[\w$]+", c["name"].replace(".", "_"))][:40]


def _arg(a: Analysis, t, n: int, p) -> tuple:
    """``(declaration, name, comment)`` of one handler parameter."""
    typ, name = norm(p.type), p.name if _IDENT.match(p.name or "") and p.name not in ("target", "actor", "seed_", "value_", "admin") else f"arg{n}"
    base = typ.split("[")[0]
    for c in a.c.linear:
        if base in c.sol.structs or base in c.sol.enums:
            typ = f"{c.name}.{typ}"
    dynamic = typ.endswith("]") or typ in ("bytes", "string") or a.m.kind_of(base, t.owner.unit) == "struct"
    return f"{typ}{' calldata' if dynamic else ''} {name}", name, typ


def invariant_skeleton(a: Analysis) -> str:
    """Foundry invariant test for one contract, to be completed by the operator."""
    name, cands = a.c.name, candidates(a)
    out = ["// SPDX-License-Identifier: UNLICENSED",
           "// SKELETON generated from source structure. It proves nothing until every TODO is done and",
           "// each invariant was checked against the protocol's documentation. Run it on a local node only.",
           "pragma solidity ^0.8.13;", "", 'import {Test} from "forge-std/Test.sol";', f'import "{a.c.unit.name if a.c.unit.name != "input.sol" else "src/" + name + ".sol"}"; '
           "// TODO adjust the path", "", "interface IERC20Like { function balanceOf(address who) external view returns (uint256); }", "",
           f"contract {name}Handler is Test {{", f"    {name} internal target;", "    address internal admin;", "    address internal actor;",
           "    address[] public actors;", "    mapping(bytes32 => uint256) public calls; // successful calls: check that none stays at zero", "",
           f"    constructor({name} target_, address admin_) {{", "        target = target_;", "        admin = admin_;",
           '        for (uint256 i; i < 4; ++i) actors.push(makeAddr(string.concat("actor", vm.toString(i))));',
           "        // TODO fund the actors (deal) and approve the target for every token it pulls", "    }", "",
           "    function actorCount() external view returns (uint256) { return actors.length; }", "",
           "    modifier asActor(uint256 seed_) {", "        actor = actors[bound(seed_, 0, actors.length - 1)];", "        vm.startPrank(actor);", "        _;",
           "        vm.stopPrank();", "    }"]
    used: dict = {}
    for t in a.traces:
        if t.fn.kind != "function":
            continue
        used[t.name] = used.get(t.name, 0) + 1
        label = t.name + (f"_{used[t.name]}" if used[t.name] > 1 else "")
        who = access(a, t)
        rows = [_arg(a, t, n, p) for n, p in enumerate(t.fn.params)]
        pay = t.fn.mutability == "payable"
        decl = ", ".join(["uint256 seed_", *(["uint256 value_"] if pay else []), *(r[0] for r in rows)])
        out += ["", f"    // {clip(t.fn.signature, 160)}: callable by {who}" + (f"; writes {_names(w.id for w in t.of('write'))}" if t.of("write") else "")]
        if any(x.startswith("role:") for x in a.at(t)):
            out.append("    // TODO privileged: left out of the user handler. Add a separate handler that pranks as `admin` if admin actions are in the model.")
            continue
        out.append(f"    function {label}({decl}) external asActor(seed_) {{")
        if pay:
            out += ["        value_ = bound(value_, 0, 100 ether);", "        vm.deal(actor, value_);"]
        for _, var, typ in rows:
            if re.match(r"uint(?:\d+)?$", typ):
                top = "type(uint96).max" if typ == "uint256" or int(typ[4:]) > 96 else f"type({typ}).max"
                out.append(f"        {var} = {'' if typ == 'uint256' else typ + '('}bound({var}, 0, {top}){'' if typ == 'uint256' else ')'}; // TODO realistic range")
        out += [f"        try target.{t.name}{'{value: value_}' if pay else ''}({', '.join(r[1] for r in rows)}) {{", f'            calls["{label}"]++;', "        } catch {}", "    }"]
    out += ["}", "", f"contract {name}InvariantTest is Test {{", f"    {name} internal target;", f"    {name}Handler internal handler;",
            '    address internal admin = makeAddr("admin");']
    if any(c["name"] == "share_price_never_falls" for c in cands):
        out.append("    uint256 internal lastPrice;")
    fixed = [c["initial"] for c in cands if c.get("initial") and c["code"]]
    out += [f"    {typ} internal initial_{sid};" for typ, sid, _ in fixed]
    ctor = next((f for f in a.c.sol.functions if f.kind == "constructor"), None)
    args = ", ".join(f"/* {p.type} {p.name} */" for p in ctor.params) if ctor else ""
    out += ["", "    function setUp() public {", "        vm.startPrank(admin);", f"        target = new {name}({args}); // TODO constructor arguments, proxy, initializer",
            "        vm.stopPrank();", f"        handler = new {name}Handler(target, admin);"]
    out += [f"        initial_{sid} = target.{got}();" for _, sid, got in fixed]
    out += ["        targetContract(address(handler));", "    }"]
    for c in cands:
        out += ["", f"    // {c['why']}"]
        fn = f"    function invariant_{c['name'].replace('.', '_').replace('@', '_')}() public {{"
        if c["code"]:
            out += [fn, *("        " + line for line in c["code"]), "    }"]
        else:
            out.append(f"    // TODO {c['name']}: no public getter; expose the state through a harness contract and assert it here")
    if not cands:
        out += ["", "    // TODO no accounting relation was recognised; write the property the protocol promises"]
    return "\n".join(out + ["}", ""])
