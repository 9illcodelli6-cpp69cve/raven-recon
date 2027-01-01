"""Walk every entry point of a contract with modifiers and internal calls expanded.

A :class:`Trace` is the ordered list of what one entry point does: state reads and writes,
external calls, checks, divisions, casts ... each with the branch and loop it sits in. Values
carry *tags* that say where they come from, so a detector can ask "is this call target a
parameter?" or "does the signed digest contain the chain id?". The tags are:

``p:x`` parameter x of the entry point, ``s:x`` state variable, ``i:x`` immutable, ``x:f`` result
of external call f, ``const``, ``sender`` ``origin`` ``value`` ``this`` ``time`` ``block`` (entropy),
``chainid``, ``domain``, ``hash``, ``rec`` (recovered signer), ``proof``, ``bal:this`` ``bal:other``,
``spot:*``, ``cl:*`` (Chainlink round), ``len:x``, ``max:T`` and the arithmetic shapes ``div`` ``ceil``
``plusc`` (a constant was added) ``scaled`` ``mod`` ``masked`` ``enc`` (ABI-encoded here, so the selector is fixed) ``d:<n>`` (result of division event n)
``a:<n>`` (result of arithmetic event n, which can wrap around), ``entropy`` (block hash, proposer, difficulty).

It is a path-insensitive walk, not symbolic execution: loops are walked once, values of both
branches are merged, external code is not followed.
"""
from __future__ import annotations

import re

from ...analyzers.solidity_lint import SolFunction
from .project import Contract, Project, Unit, invocations
from .syntax import N, parse_expr

MAX_STEPS = 40_000          # expressions evaluated per entry point
MAX_EVENTS = 5_000          # ... and things recorded per entry point
MAX_TOTAL = 6_000_000       # ... and per run
MAX_INLINE = 14
SHAPES = frozenset(("div", "ceil", "plusc", "scaled", "mod", "masked", "hash", "enc"))
NONE: frozenset = frozenset()

_ELEMENTARY = re.compile(r"(?:u?int\d{0,3}|bytes\d{0,2}|address|bool|string|byte)$")
VIEW_NAME = re.compile(
    r"(?:balanceOf|totalSupply|allowance|decimals|symbol|name|owner|ownerOf|asset|token[01]?|factory|slot0|observe|consult|"
    r"(?:get|is|has|can|preview|convertTo|max|latest|quote|view|calc|compute|check|supports|total)[A-Z_0-9]\w*|"
    r"[A-Z][A-Z0-9_]+|price\w*|\w*[pP]rice|exchangeRate\w*|totalAssets|nonces|eip712Domain|isValidSignature|canCall)$")
_ACTS = re.compile(r"(?:accrue|burn|cancel|checkpoint|claim|collect|deposit|distribute|drip|exec|exit|harvest|mint|notify|on[A-Z]|poke|rebalance|rebase|redeem|refund|release|"
                   r"reset|run|settle|skim|stake|start|stop|sweep|sync|trigger|unlock|lock|unstake|update|unwrap|wrap|withdraw|work)", re.I)
ROLE_NAME = re.compile(
    r"_?(?:(?:only|check|require|assert|enforce|ensure|validate|auth|authorize|verify)(?:Is)?(?:[A-Z]\w*)?"
    r"(?:Owner|Admin|Role|Auth|Gov|Operator|Manager|Keeper|Minter|Guardian|Sender|Caller|Controller|Timelock|Multisig|"
    r"Permission|Upgrade|CanCall|Strateg|Vault|Self|Pool|Bridge|Deployer|Dao|DAO)\w*|only[A-Z]\w*|auth|authorized|requiresAuth\w*|restricted|"
    r"isOwner|isAuthorized)$")
LOCK_NAME = re.compile(r"(?:non|no|not|_?prevent)_?re-?entran\w*|(?<!time)locks?$|mutex|globalLock", re.I)
INIT_NAME = re.compile(r"(?:re)?initializer$|onlyInitializing$")
_MULDIV = re.compile(r"(?:full|unsafe)?(?:mulDiv|MulDiv|mul_div|fmul|fdiv|mulWad|divWad|mulDivFixedPoint|[wr]mul|[wr]div|[wr]adMul|[wr]adDiv|"
                     r"rayMul|rayDiv|percentMul|percentDiv)(Down|Up|RoundingUp|RoundUp|Ceil)?$")
_TOKEN_OPS = {"safeTransfer": "transfer", "safeTransferFrom": "transferFrom", "forceApprove": "approve", "safeApprove": "approve",
              "safeIncreaseAllowance": "approve", "safeDecreaseAllowance": "approve", "safeApproveWithRetry": "approve",
              "safeTransferFrom2": "transferFrom", "safeTransferIn": "transferFrom", "trySafeTransfer": "transfer"}
_ETH_OPS = ("sendValue", "safeTransferETH", "safeTransferNative", "forceSafeTransferETH", "transferETH")
_RECOVER = ("recover", "tryRecover", "recoverSigner", "recoverCalldata", "isValidSignatureNow", "isValidSignature", "isValidERC1271SignatureNow",
            "isValidSignatureNowCalldata")
_PROOF = ("verify", "verifyCalldata", "processProof", "processProofCalldata", "multiProofVerify", "multiProofVerifyCalldata")
_PROVES = re.compile(r"(?:process|verify|check)\w*(?:Inclusion|Proof|Merkle)\w*$")
_CL = ("roundId", "answer", "startedAt", "updatedAt", "answeredInRound")


class V:
    """Abstract value: provenance tags, type, and the state location it was read from."""

    __slots__ = ("tags", "typ", "ref", "keys", "sp", "elems", "fields", "lit", "cond", "call")

    def __init__(self, tags=NONE, typ="", ref=None, keys=(), sp=False, elems=None, fields=None, lit=None, cond=None, call=None):
        self.tags = tags if isinstance(tags, frozenset) else frozenset(tags)
        self.typ, self.ref, self.keys, self.sp = typ, ref, keys, sp
        self.elems, self.fields, self.lit, self.cond, self.call = elems, fields, lit, cond, call

    def but(self, **kw) -> "V":
        out = V(self.tags, self.typ, self.ref, self.keys, self.sp, self.elems, self.fields, self.lit, self.cond, self.call)
        for k, v in kw.items():
            setattr(out, k, v)
        if "tags" in kw and not isinstance(out.tags, frozenset):
            out.tags = frozenset(out.tags)
        return out

    def has(self, prefix: str) -> bool:
        return any(t.startswith(prefix) for t in self.tags)

    def names(self, prefix: str) -> set:
        return {t[len(prefix):] for t in self.tags if t.startswith(prefix)}

    def __repr__(self):
        return f"V({','.join(sorted(self.tags))}|{self.typ}|{self.ref})"


def union(values, typ="") -> V:
    values = [v for v in values if v is not None]
    tags = frozenset().union(*(v.tags for v in values)) if values else NONE
    refs = {v.ref for v in values}
    one = values[0] if values else V()
    same = len(refs) == 1
    fields = None
    if any(v.fields for v in values) and not any(v.fields and "?" in v.fields for v in values):
        fields = {k: union([(v.fields or {}).get(k) or V(v.tags) for v in values]) for k in set().union(*(v.fields or () for v in values))}
    return V(tags, typ or one.typ, one.ref if same else None, one.keys if same else (), sp=bool(values) and all(v.sp for v in values), fields=fields,
             lit=one.lit if len({v.lit for v in values}) == 1 else None, call=next((v.call for v in values if v.call), None))


# ── conditions: ("and"|"or", [...]), ("cmp", op, left, right), ("val", V, positive) ──

_NEG = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}


def cond_of(v: V) -> tuple:
    return v.cond or ("val", v, True)


def negate(c: tuple) -> tuple:
    if c[0] in ("and", "or"):
        return ("or" if c[0] == "and" else "and", [negate(x) for x in c[1]])
    if c[0] == "cmp":
        return ("cmp", _NEG[c[1]], c[2], c[3])
    return ("val", c[1], not c[2])


def conjuncts(c: tuple) -> list:
    return [y for x in c[1] for y in conjuncts(x)] if c[0] == "and" else [c]


def leaves(c: tuple) -> list:
    return [y for x in c[1] for y in leaves(x)] if c[0] in ("and", "or") else [c]


def cond_values(c: tuple) -> list:
    return [v for a in leaves(c) for v in (a[2:4] if a[0] == "cmp" else a[1:2])]


def cond_tags(c: tuple) -> frozenset:
    return frozenset().union(NONE, *(v.tags for v in cond_values(c)))


class Ev:
    """One thing an entry point does. ``kind``: read write call check div muldiv mod cast recover emit loop mod_ create
    selfdestruct unknown return. The other attributes depend on it."""

    pointer = cached = False

    def __init__(self, kind, seq, tok, frame, path, loops, **kw):
        self.kind, self.seq, self.tok, self.frame, self.path, self.loops = kind, seq, tok, frame, path, loops
        self.__dict__.update(kw)

    @property
    def unit(self) -> Unit:
        return self.frame.unit

    @property
    def line(self) -> int:
        return self.frame.unit.line(self.tok)

    def __repr__(self):
        keep = {k: v for k, v in self.__dict__.items() if k not in ("seq", "tok", "frame", "path", "loops", "node")}
        return f"Ev({self.seq} L{self.line} {keep})"


class Span:
    """Region of the trace whose end is known only later (a frame or a loop)."""
    end = float("inf")


class Frame(Span):
    def __init__(self, fn, owner: Contract, unit: Unit, depth: int):
        self.fn, self.owner, self.unit, self.depth = fn, owner, unit, depth
        self.env: dict = {}
        self.returns: list = []
        self.assumes: list = []
        self.caller, self.call_tok = None, -1      # where the walk entered this function
        self.wraps = unit.wraps                    # arithmetic here does not revert on overflow


class Trace:
    def __init__(self, contract: Contract, owner: Contract, fn: SolFunction):
        self.contract, self.owner, self.fn = contract, owner, fn
        self.name = fn.name or fn.kind
        self.label = f"{contract.name}.{self.name}"
        self.events: list = []
        self.dead: dict = {}              # (branch, arm) -> (seq where the arm ended, span it leaves)
        self.conds: dict = {}             # (branch, arm) -> condition of that arm
        self.truncated = self.reverts = False     # reverts: every path ends in a revert (simulation helpers)
        self._size, self._kinds = -1, {}
        self.returned: V = V()

    @property
    def mutating(self) -> bool:
        return self.fn.mutability not in ("view", "pure") and not self.reverts

    def of(self, *kinds) -> list:
        if self._size != len(self.events):
            self._size, self._kinds = len(self.events), {}
            for e in self.events:
                self._kinds.setdefault(e.kind, []).append(e)
        if len(kinds) == 1:
            return self._kinds.get(kinds[0], [])
        return sorted((e for k in kinds for e in self._kinds.get(k, ())), key=lambda e: e.seq)

    def reaches(self, a: Ev, b: Ev) -> bool:
        """Can ``b`` run after ``a`` on one path?"""
        if b.seq <= a.seq:
            return False
        arms = dict(b.path)
        for branch, arm in a.path:
            if arms.get(branch, arm) != arm:
                return False
            left = self.dead.get((branch, arm))
            if left and left[0] <= b.seq < left[1].end:
                return False
        return True

    def dominates(self, a: Ev, b: Ev) -> bool:
        """``a`` runs before ``b`` on every path that reaches ``b``."""
        return a.seq < b.seq and set(a.path) <= set(b.path)


# ── types ────────────────────────────────────────────────────────────────────

def norm(t: str) -> str:
    t = t.strip()
    return {"uint": "uint256", "int": "int256", "addresspayable": "address", "address payable": "address", "byte": "bytes1"}.get(t, t)


def mapping_value(t: str) -> str:
    """Value type of ``mapping(K => V)``."""
    inner = t[t.find("(") + 1:t.rfind(")")]
    depth = 0
    for i, ch in enumerate(inner):
        depth += (ch == "(") - (ch == ")")
        if ch == "=" and inner[i + 1:i + 2] == ">" and not depth:
            value = inner[i + 2:].strip()
            if not value.startswith("mapping") and " " in value and value.split()[-1] not in ("payable",):
                value = value.rsplit(" ", 1)[0]          # named value (0.8.18+)
            return norm(value)
    return ""


def pointer_id(t: str) -> str:
    """Name for storage reached through a slot constant (ERC-7201, diamond storage)."""
    return "storage" if t.startswith("mapping") else t.rpartition(".")[2]


def pool_ratio(num: V, den: V) -> bool:
    """One live token balance divided by another one of the same account: a spot price."""
    return any(b in num.tags and b in den.tags and (b == "bal:other" or not (num.has("s:") or den.has("s:"))) for b in ("bal:other", "bal:this"))


def has_hole(stmts: list) -> bool:
    """The modified function's body (``_``) runs somewhere in these statements."""
    return any(s.k == "hole" or s.k == "block" and has_hole(s.body) or s.k == "if" and (has_hole(s.a) or has_hole(s.b)) for s in stmts)


def text_of(n) -> str:
    """Canonical text of an expression, for comparing two of them."""
    if n is None:
        return ""
    k = n.k
    if k == "id":
        return n.name
    if k in ("num", "str"):
        return n.text + getattr(n, "unit", "")
    if k == "mem":
        return text_of(n.x) + "." + n.name
    if k == "idx":
        return f"{text_of(n.x)}[{text_of(n.i)}]"
    if k == "call":
        return text_of(n.f) + "(" + ",".join(map(text_of, n.args)) + ")"
    if k in ("bin", "assign"):
        return f"({text_of(n.l)}{n.op}{text_of(n.r)})"
    if k == "un":
        return n.op + text_of(n.x)
    if k == "cond":
        return f"({text_of(n.c)}?{text_of(n.a)}:{text_of(n.b)})"
    if k in ("tuple", "array"):
        return "(" + ",".join(map(text_of, n.items)) + ")"
    return f"#{n.t}"


def operands(n) -> tuple:
    """Left and right operand of an arithmetic node, also for ``a.mul(b)`` and ``Lib.mul(a, b)``."""
    if n.k in ("bin", "assign"):
        return n.l, n.r
    if n.k == "call" and n.args:
        return (n.args[0], n.args[1]) if len(n.args) > 1 else (getattr(n.f, "x", None), n.args[0])
    return None, None


class OutOfSteps(Exception):
    pass


# ── the walk ─────────────────────────────────────────────────────────────────

class Model:
    """Name and function lookup for one deployed contract (``contract.linear``)."""

    def __init__(self, project: Project, contract: Contract, budget: list = None):
        self.p, self.c = project, contract
        self.budget = budget if budget is not None else [MAX_TOTAL]
        seen: dict = {}
        for c in contract.linear:
            for v in c.sol.state_vars:
                seen.setdefault(v.name, []).append(c)
        self.vars: dict = {}                   # id -> (SolStateVar, Contract)
        self._id: dict = {}
        for name, owners in seen.items():
            for c in owners:
                sid = name if len(owners) == 1 else f"{name}@{c.name}"
                self._id[(c.name, name)] = sid
                self.vars[sid] = (next(v for v in c.sol.state_vars if v.name == name), c)
        self._const: dict = {}

    def view_tags(self, target: Contract, fn: SolFunction, owner: Contract) -> frozenset:
        """Price-source tags of a view function in another contract of the project."""
        key = (target.unit.name, target.name, fn.line, fn.name)
        cache = self.p.summaries
        if key not in cache:
            cache[key] = NONE
            tags = Model(self.p, target, self.budget).trace(owner, fn).returned.tags
            cache[key] = frozenset(x for x in tags if x.startswith(("spot:", "lp:", "twap"))) | tags & {"div"} if any(
                x.startswith(("spot:", "lp:")) for x in tags) else NONE
        return cache[key]

    def state(self, name: str, owner: Contract):
        for c in (*owner.linear, *(self.c.linear if owner.kind != "library" else ())):
            sid = self._id.get((c.name, name))
            if sid is not None:
                return sid, self.vars[sid][0], c
            for v in c.sol.state_vars if c not in self.c.linear else ():
                if v.name == name:
                    return f"{name}@{c.name}", v, c
        got = self.p.constant(name, owner.unit)
        return (name, *got) if got else None

    def functions(self, name: str, linear, argc: int = -1, body: bool = True):
        for c in linear:
            hits = [f for f in c.sol.functions if f.name == name and f.kind == "function" and (f.has_body or not body)
                    and argc in (-1, len(f.params))]
            if hits:
                yield c, hits

    def function(self, name: str, args: list, linear):
        """Most derived implementation for a call, overloads picked by argument types."""
        for c, hits in self.functions(name, linear, len(args)):
            if len(hits) == 1:
                return c, hits[0]
            return c, max(hits, key=lambda f: sum(norm(p.type) == a.typ for p, a in zip(f.params, args)))
        return None

    def modifier(self, name: str):
        for c in self.c.linear:
            for m in c.sol.modifiers:
                if m.name == name and m.has_body:
                    return c, m
        return None

    def kind_of(self, typ: str, unit: Unit) -> str:
        """elementary | mapping | array | struct | enum | contract | library | other"""
        if not typ:
            return "other"
        if typ.startswith("mapping"):
            return "mapping"
        if typ.endswith("]"):
            return "array"
        if _ELEMENTARY.match(typ):
            return "elementary"
        if self.p.struct(typ, unit):
            return "struct"
        name = typ.rpartition(".")[2]
        if name in self.p.value_types:
            return "elementary"
        if any(name in u.enums for u in self.p.units.values()):
            return "enum"
        c = self.p.find(typ, unit)
        if c:
            return "library" if c.kind == "library" else "contract"
        return "contract" if re.match(r"_?[A-Z]", typ) and "." not in typ and name not in unit.data_types else "other"

    def entry_points(self) -> list:
        """``(owner, function)`` of everything callable from outside, overridden versions dropped."""
        out, seen = [], set()
        for c in self.c.linear:
            for f in c.sol.functions:
                if f.visibility not in ("public", "external") or f.kind == "constructor":
                    continue
                key = (f.name or f.kind, tuple(norm(p.type).rpartition(".")[2] for p in f.params))
                if key in seen or not f.has_body:
                    continue
                seen.add(key)
                out.append((c, f))
        return out

    def trace(self, owner: Contract, fn: SolFunction) -> Trace:
        return _Walk(self, Trace(self.c, owner, fn)).run()


class _Walk:
    def __init__(self, model: Model, trace: Trace):
        self.m, self.tr, self.p = model, trace, model.p
        self.seq = self.steps = self.branches = 0
        self.path: tuple = ()
        self.loops: tuple = ()
        self.stack: list = []
        self.holes: list = []
        self.loop_spans: list = []
        self.calls: list = []
        self.fr: Frame = None
        self.gone = False                          # an internal function that always reverts was called

    def emit(self, kind, tok, **kw) -> Ev:
        self.seq += 1
        if self.seq > MAX_EVENTS:
            raise OutOfSteps
        e = Ev(kind, self.seq, tok, self.fr, self.path, self.loops, **kw)
        self.tr.events.append(e)
        return e

    def run(self) -> Trace:
        tr = self.tr
        args = [V({f"p:{p.name or n}"}, norm(p.type)) for n, p in enumerate(tr.fn.params)]
        try:
            tr.returned = self.invoke(tr.owner, tr.fn, args)
        except (OutOfSteps, RecursionError):
            tr.truncated = True
        self.m.budget[0] -= self.steps
        return tr

    # ── functions, modifiers ─────────────────────────────────────────────────
    def invoke(self, owner: Contract, fn: SolFunction, args: list, unit: Unit = None) -> V:
        """Walk ``fn`` with ``args`` bound and return its abstract result."""
        unit = unit or owner.unit
        key = (unit.name, fn.body_start)
        if len(self.stack) >= MAX_INLINE or key in self.stack:
            return V(union(args).tags, norm(fn.returns[0].type) if fn.returns else "")
        caller, fr = self.fr, Frame(fn, owner, unit, len(self.stack))
        fr.caller, fr.call_tok = caller, self.calls[-1] if self.calls else -1
        holes, self.holes = self.holes, []
        for p, a in zip(fn.params, args):
            if p.name:
                fr.env[p.name] = a.but(typ=norm(p.type) or a.typ, sp=p.location == "storage")
        for r in fn.returns:
            if r.name:
                t = norm(r.type)
                fr.env[r.name] = V(NONE, t, ref=pointer_id(t) if r.location == "storage" else None,
                                   sp=r.location == "storage", lit=0)
        self.fr = fr
        self.stack.append(key)
        try:
            self.modifiers(fr, invocations(unit, fn) if fn.modifiers else [], 0)
            out = self.result(fr)
            if caller is not None and _PROVES.match(fn.name) and out.typ in ("bool", "bytes32"):
                out = out.but(tags=out.tags | {"proof"}, cond=None)            # hand-written Merkle code
            return out
        finally:
            self.stack.pop()
            fr.end = self.seq + 1
            self.fr, self.holes = caller, holes

    def modifiers(self, fr: Frame, mods: list, n: int) -> None:
        if n >= len(mods):
            if self.block(self.p.body(fr.unit, fr.fn)) == "revert":
                if fr.depth:
                    self.gone = True
                else:
                    self.tr.reverts = True
            return
        name, args, tok = mods[n]
        found = self.m.modifier(name.rpartition(".")[2])
        values = [self.ev(a) for a in args]
        if found is None and self.p.find(name, fr.unit):           # base constructor
            return self.modifiers(fr, mods, n + 1)
        self.emit("mod_", tok, name=name, args=values, known=found is not None,
                  trusted=found is not None and (found[0].unit.vendor or found[1].name == "restricted"))
        if found is None:
            return self.modifiers(fr, mods, n + 1)
        owner, mod = found
        inner = Frame(mod, owner, owner.unit, fr.depth)
        inner.env = {p.name: a.but(typ=norm(p.type)) for p, a in zip(mod.params, values) if p.name}

        def hole():
            keep, self.fr = self.fr, fr
            self.modifiers(fr, mods, n + 1)
            self.fr = keep
        self.holes.append(hole)
        self.fr = inner
        self.block(self.p.body(owner.unit, mod))
        inner.end = self.seq + 1
        self.fr = fr
        self.holes.pop()

    def result(self, fr: Frame) -> V:
        fn = fr.fn
        rows = list(fr.returns)
        named = [fr.env[r.name] for r in fn.returns if r.name and r.name in fr.env]
        if named and len(named) == len(fn.returns) and (not rows or any(v is None for v, _ in rows)
                                                        or any(v.lit != 0 or v.sp for v in named)):
            rows.append((named[0] if len(named) == 1 else V(union(named).tags, "", elems=named), []))
        rows = [(v, c) for v, c in rows if v is not None]
        types = [norm(r.type) for r in fn.returns]
        if not rows:
            return V(NONE, types[0] if types else "")
        if len(types) > 1:
            parts = [[] for _ in types]
            for v, _ in rows:
                for n in range(len(types)):
                    parts[n].append(v.elems[n] if v.elems and n < len(v.elems) and v.elems[n] else V(v.tags))
            elems = [union(vs, t).but(sp=False) for vs, t in zip(parts, types)]
            return V(union(elems).tags, "", elems=elems)
        out = union([v for v, _ in rows], types[0] if types else "")
        if len(rows) == 1:
            out = rows[0][0].but(typ=types[0] if types else rows[0][0].typ)
        elif all("const" in v.tags and not v.has("s:") for v, _ in rows):        # a status: it depends on what was tested
            out.tags |= frozenset(x for _, conds in rows for c in conds for x in cond_tags(c)) - SHAPES
        if types == ["bool"]:
            arms = [("and", [*conds, *([] if v.lit == 1 else [cond_of(v)])]) for v, conds in rows if v.lit != 0 or v.cond]
            if arms and any(a[1] for a in arms):
                out = V(out.tags | frozenset().union(*(cond_tags(a) for a in arms)), "bool", cond=arms[0] if len(arms) == 1 else ("or", arms),
                        call=out.call)
        return out

    # ── statements ───────────────────────────────────────────────────────────
    def block(self, stmts: list):
        """Walk statements; returns "return", "revert", "loop" when control does not fall through."""
        for s in stmts:
            end = self.stmt(s)
            if end:
                return end
        return None

    def check(self, tok: int, cond: tuple, hard: bool = True) -> None:
        self.emit("check", tok, cond=cond, hard=hard)
        self.fr.assumes.append(cond)

    def stmt(self, s: N):
        k = s.k
        if k == "expr":
            e = s.e
            if e.k == "call" and e.f.k == "id" and e.f.name in ("revert", "selfdestruct", "suicide"):
                self.ev(e)
                return "revert" if e.f.name == "revert" else "return"
            self.gone = False
            v = self.ev(e)
            if v.call is not None and e.k == "call":
                v.call.ignored = True
            if self.gone and e.k == "call":                            # _revert(Error.selector);
                self.gone = False
                return "revert"
            return None
        if k == "decl":
            v = self.ev(s.e) if s.e else None
            for n, var in enumerate(s.vars):
                if var is None or not var[1]:
                    continue
                typ, name, loc, at = var
                typ = "" if typ == "var" else norm(typ)
                if v is None:
                    got = V(NONE, typ, ref=pointer_id(typ) if loc == "storage" else None, sp=loc == "storage", lit=0)
                    if self.fr.unit.legacy and loc != "memory" and self.m.kind_of(typ, self.fr.unit) in ("struct", "array"):
                        got = V({"stray"}, typ, keys=(at,))                 # 0.4: a pointer to slot 0 until it is assigned
                else:
                    got = (v.elems[n] if s.tuple and v.elems and n < len(v.elems) and v.elems[n] else
                           V(v.tags, call=v.call) if s.tuple else v)
                    if not loc and got.sp and got.ref and self.m.kind_of(typ or got.typ, self.fr.unit) in ("struct", "array", "mapping"):
                        loc = "storage"                                     # the default before 0.5
                    if loc == "memory" and got.sp and got.ref:
                        self.emit("read", s.t, id=got.ref, keys=got.keys, pointer=False)
                    got = got.but(typ=typ or got.typ, sp=loc == "storage")
                self.fr.env[name] = got
            if v is not None and v.call is not None and s.tuple and s.vars:
                v.call.flag = s.vars[0][1] if s.vars[0] else None      # (bool ok, ) = x.call(...)
                v.call.tupled = True
            return None
        if k == "block":
            keep, self.fr.wraps = self.fr.wraps, self.fr.wraps or s.unchecked
            end = self.block(s.body)
            self.fr.wraps = keep
            return end
        if k == "if":
            return self.if_(s)
        if k == "for":
            return self.for_(s)
        if k == "return":
            v = self.ev(s.e) if s.e else None
            self.fr.returns.append((v, list(self.fr.assumes)))
            if v is not None:
                self.emit("return", s.t, value=v)
            return "return"
        if k == "revert":
            return "revert"
        if k == "emit":
            args = [self.ev(a) for a in s.e.args] if s.e and s.e.k == "call" else []
            self.emit("emit", s.t, name=text_of(s.e.f) if s.e and s.e.k == "call" else "", args=args)
            return None
        if k in ("break", "continue"):
            return "loop"
        if k == "hole":
            if self.holes:
                hole = self.holes.pop()
                hole()
                self.holes.append(hole)
            return None
        if k == "try":
            v = self.ev(s.e)
            if v.call is not None:
                v.call.caught = True
            for n, var in enumerate(s.vars):
                if var and var[1]:
                    self.fr.env[var[1]] = (v.elems[n] if v.elems and n < len(v.elems) else v).but(typ=norm(var[0]), sp=False)
            return self.arms([(None, arm) for arm in s.arms])
        if k == "asm":
            self.asm(s)
            x, m, i = self.fr.unit.lex.texts, self.fr.unit.lex.match, s.start
            while i < s.end:                                           # assembly { ... revert(0, 4) } outside any branch
                if x[i] == "revert" and x[i + 1] == "(":
                    return "revert"
                i = m[i] + 1 if m[i] > i else i + 1
        return None

    def arms(self, arms: list):
        """Walk alternatives (condition or None, statements) and merge the local variables."""
        self.branches += 1
        fr, branch = self.fr, self.branches
        start, ends, envs = fr.env, [], []
        depth = len(fr.assumes)
        for n, (cond, body) in enumerate(arms):
            outer, self.path = self.path, (*self.path, (branch, n))
            fr.env = dict(start)
            if cond:
                fr.assumes.append(cond)
                self.tr.conds[(branch, n)] = cond
            end = self.block(body)
            del fr.assumes[depth:]
            self.path = outer
            ends.append(end)
            if end:
                span = fr if end == "return" else self.loop_spans[-1] if end == "loop" and self.loop_spans else Span()
                self.tr.dead[(branch, n)] = (self.seq + 1, span)
            else:
                envs.append(fr.env)
        if not envs:
            fr.env = start
        elif len(envs) == 1:
            fr.env = envs[0]
        else:
            merged = {}
            for name in start:
                vs = [e.get(name) for e in envs]
                merged[name] = vs[0] if all(v is vs[0] for v in vs) else union(vs, vs[0].typ)
            fr.env = merged
        self.last_ends = ends
        if all(ends):
            return "return" if "return" in ends else "loop" if "loop" in ends else "revert"
        return None

    def if_(self, s: N):
        cond = cond_of(self.ev(s.c))
        for arm, other, holds in ((s.a, s.b, cond), (s.b, s.a, negate(cond))):
            if self.holes and has_hole(arm) and not has_hole(other):     # modifier m { if (ok) _; } works like require(ok)
                self.check(s.t, holds, hard=False)
                return self.block(arm)
        end = self.arms([(cond, s.a), (negate(cond), s.b)])
        ends = self.last_ends
        if bool(ends[0]) != bool(ends[1]):
            self.check(s.t, negate(cond) if ends[0] else cond, hard=(ends[0] or ends[1]) == "revert")
        return end

    def for_(self, s: N):
        if s.init is not None:
            self.stmt(s.init)
        self.branches += 1
        outer, self.loops = self.loops, (*self.loops, self.branches)
        span = Span()
        self.loop_spans.append(span)
        bound = self.ev(s.c) if s.c else V()
        self.emit("loop", s.t, bound=bound, id=self.branches)
        self.arms([(None, s.body + ([N("expr", s.t, e=s.post)] if s.post else []))])
        span.end = self.seq + 1
        self.loop_spans.pop()
        self.loops = outer
        return None

    # ── inline assembly ──────────────────────────────────────────────────────
    def asm(self, s: N) -> None:
        lex, env = self.fr.unit.lex, self.fr.env
        x, m, kinds = lex.texts, lex.match, lex.kinds
        ops = {x[i] for i in range(s.start, s.end) if x[i + 1] == "("}

        mem: set = set()                                            # what mstore put there, hashed later (computed slots)

        def tags(a: int, b: int) -> frozenset:
            out = set()
            for i in range(a, b + 1):
                t = x[i]
                if kinds[i] != "i":
                    continue
                if x[i + 1] == "(":
                    out |= {"caller": {"sender"}, "origin": {"origin"}, "callvalue": {"value"}, "chainid": {"chainid"},
                            "address": {"this"}, "timestamp": {"time"}, "calldataload": {"p:msg.data"}, "keccak256": {"hash"},
                            "call": {"x:asm"}, "delegatecall": {"x:asm"}, "staticcall": {"x:asm"}}.get(t, set())
                    if t == "keccak256":
                        out |= mem
                    if t in ("sload", "tload"):
                        out.add("s:" + slot(i + 2))
                elif t in env:
                    out |= env[t].tags
            return frozenset(out)

        def slot(i: int) -> str:
            """Slot constant passed to sload or sstore: unstructured storage."""
            at = env.get(x[i])
            got = self.m.state(x[i], self.fr.owner) if at is None and kinds[i] == "i" else None
            return "slot:" + (at.ref if at is not None and at.ref and not at.sp else got[0] if got else x[i] if kinds[i] == "i" else "asm")

        def split(o: int) -> list:
            out, a, j = [], o + 1, o + 1
            while j <= m[o]:
                if j == m[o] or x[j] == ",":
                    out.append((a, j - 1))
                    a = j + 1
                elif m[j] > j:
                    j = m[j]
                j += 1
            return out

        if "caller" in ops and "revert" in ops and ops & {"sload", "eq", "sub", "xor"}:
            self.check(s.t, ("val", V({"sender", "asmauth"}), True))
        used = union([env[x[i]] for i in range(s.start, s.end) if x[i] in env and x[i + 1] != ":="])
        if "x:ok" in used.tags:
            self.emit("asmuse", s.t, args=[used])
        if ops & {"tload", "tstore"} or "sload" in ops and "sstore" in ops and "revert" in ops:
            self.emit("asmlock", s.t)
        for i in range(s.start, s.end):
            t = x[i]
            if t == ":=":
                b = m[i + 2] if x[i + 2] == "(" else i + 1
                name = x[i - 1]
                if name in env:
                    alone = x[i + 1] == "sload" and b == i + 4
                    env[name] = V(tags(i + 1, b), env[name].typ, ref=slot(i + 3) if alone else None)
                elif name == "slot" and x[i - 3] in env and env[x[i - 3]].sp:      # $.slot := keccak256(id, ...)
                    at = tags(i + 1, b)
                    if "hash" in at and at - {"hash", "const"}:
                        env[x[i - 3]] = env[x[i - 3]].but(keys=(V(at),))
                elif x[i - 2] != "." and kinds[i - 1] == "i":
                    env[name] = V(tags(i + 1, b), "uint256")
            elif x[i + 1] == "(" and kinds[i] == "i" and m[i + 1] > i:
                args = split(i + 1)
                if t in ("call", "callcode", "delegatecall", "staticcall") and len(args) > 2:
                    self.emit("call", i, cls={"call": "low", "callcode": "delegatecall"}.get(t, t), target=V(tags(*args[1]), "address"),
                              method=t, args=[V(tags(args[3][0], args[-1][1]))], value=V(tags(*args[2])) if t == "call" else None,
                              view=t == "staticcall", ttype="", ignored=False, asm=True)
                elif t == "mstore" and len(args) == 2:
                    mem |= tags(*args[1]) - SHAPES
                elif t == "tstore" and len(args) == 2:
                    at = tags(*args[0])
                    if "hash" in at:                                 # a transient mapping
                        self.emit("write", i, id=slot(args[0][0]), keys=(V(at),), op="=", value=V(tags(*args[1])), typ="")
                elif t == "sstore" and len(args) == 2:
                    name = x[args[0][0]] if kinds[args[0][0]] == "i" else "asm"
                    at = env.get(name)
                    if at is not None and at.sp and at.ref and x[args[0][0] + 1] == ".":
                        self.emit("write", i, id=at.ref, keys=at.keys, op="=", value=V(tags(*args[1])), typ=at.typ)
                        continue
                    self.emit("write", i, id=slot(args[0][0]), keys=(), op="=", value=V(tags(*args[1])), typ="")
                elif t == "selfdestruct":
                    self.emit("selfdestruct", i, target=V(tags(*args[0])))

    # ── state locations ──────────────────────────────────────────────────────
    def place(self, n: N):
        """``(state id, keys, type)`` when ``n`` names a storage location, else None."""
        if n.k == "id":
            v = self.fr.env.get(n.name)
            if v is not None:
                return (v.ref, v.keys, v.typ) if v.sp and v.ref else None
            got = self.m.state(n.name, self.fr.owner)
            if got and got[1].mutability not in ("constant", "immutable"):
                return got[0], (), norm(got[1].type)
            return None
        if n.k == "mem":
            if n.x.k == "id" and n.x.name in ("msg", "block", "tx", "abi", "this", "super"):
                return None
            p = self.place(n.x)
            if p:
                fields = self.p.struct(p[2], self.fr.unit) if p[2] and not p[2].startswith("mapping") else {}
                if n.name in fields:
                    return f"{p[0]}.{n.name}", p[1], norm(fields[n.name])
            elif n.x.k == "id" and n.x.name not in self.fr.env:       # Base.variable
                c = self.p.find(n.x.name, self.fr.unit)
                if c and c in self.m.c.linear:
                    got = self.m.state(n.name, c)
                    if got and got[1].mutability not in ("constant", "immutable"):
                        return got[0], (), norm(got[1].type)
            return None
        if n.k == "idx" and n.i is not None and not n.slice:
            p = self.place(n.x)
            if p and (p[2].startswith("mapping") or p[2].endswith("]")):
                key = self.ev(n.i)
                return p[0], (*p[1], key), mapping_value(p[2]) if p[2].startswith("mapping") else norm(p[2][:p[2].rfind("[")])
            return None
        if n.k == "call":
            if n.f.k == "mem" and n.f.name in ("push", "pop"):
                return None
            fn = n.f.name if n.f.k in ("id", "mem") else ""
            if fn and not _ELEMENTARY.match(fn):
                hit = next((f for c in self.p.by_name.values() for cc in c for f in cc.sol.functions
                            if f.name == fn and f.returns and f.returns[0].location == "storage"), None)
                if hit:
                    v = self.ev(n)
                    if v.sp and v.ref:
                        return v.ref, v.keys, v.typ
        return None

    def read(self, tok: int, p: tuple) -> V:
        sid, keys, typ = p
        sp = self.m.kind_of(typ, self.fr.unit) in ("mapping", "array", "struct", "other")
        self.emit("read", tok, id=sid, keys=keys, pointer=sp)         # a pointer is not the value yet
        tags = {"s:" + sid}
        if re.search(r"domain", sid, re.I):
            tags |= {"domain"}
        return V(tags, typ, ref=sid, keys=keys, sp=sp)

    def write(self, tok: int, n: N, value: V, op: str = "=", cached: tuple = ()) -> None:
        """Assign to an lvalue. ``cached``: (operator, left value) of ``x = local - y``, a -= when the local holds x."""
        if n is None:
            return
        if n.k == "tuple":
            for i, item in enumerate(n.items):
                part = value.elems[i] if value.elems and i < len(value.elems) and value.elems[i] else V(value.tags, call=value.call)
                self.write(tok, item, part, op)
            return
        env = self.fr.env
        if n.k == "id" and n.name in env:
            old = env[n.name]
            env[n.name] = value.but(typ=old.typ or value.typ, sp=old.sp)
            return
        if n.k == "mem" and n.name == "length":
            p = self.place(n.x)
            if p and p[2].endswith("]"):                          # resizing, before 0.6
                self.emit("write", tok, id=p[0], keys=p[1], typ=p[2], value=value, size=True,
                          op={"+=": "push", "-=": "pop"}.get(op, "delete" if value.lit == 0 else "="))
                return
        p = self.place(n)
        if p:
            old = cached[1] if cached else None
            same = old is not None and old.ref == p[0] and [k.tags for k in old.keys] == [k.tags for k in p[1]]
            self.emit("write", tok, id=p[0], keys=p[1], typ=p[2], op=cached[0] if same else op, value=value, cached=same)
            return
        root, field = n, ""
        while root.k in ("mem", "idx"):
            field = root.name if root.k == "mem" and root.x.k == "id" else field
            root = root.x
        if root.k == "id" and root.name in env:                 # memory struct or array
            old = env[root.name]
            if "stray" in old.tags:
                self.emit("stray", old.keys[0], name=root.name, typ=old.typ)
            fields = dict(old.fields or {})
            if field:
                fields[field] = value
            env[root.name] = old.but(tags=old.tags | value.tags, fields=fields or None)
        elif root.k == "id":
            got = self.m.state(root.name, self.fr.owner)
            if got and got[1].mutability == "immutable":
                self.emit("write", tok, id=got[0], keys=(), typ=got[1].type, op=op, value=value, immutable=True)

    # ── expressions ──────────────────────────────────────────────────────────
    def ev(self, n: N) -> V:
        self.steps += 1
        if self.steps > MAX_STEPS or self.steps > self.m.budget[0]:
            raise OutOfSteps
        return getattr(self, "x_" + n.k)(n) if n is not None else V()

    def x_opaque(self, n):
        lex = self.fr.unit.lex
        vs = [self.fr.env[lex.texts[i]] for i in range(n.t, min(n.last, n.t + 400)) if lex.texts[i] in self.fr.env]
        return V(union(vs).tags)

    def x_num(self, n):
        try:
            t = n.text.replace("_", "")
            lit = int(t, 16) if t[:2] in ("0x", "0X") else int(float(t)) if re.search(r"[.eE]", t) else int(t)
        except (ValueError, OverflowError):
            lit = None
        scale = {"gwei": 10 ** 9, "ether": 10 ** 18, "minutes": 60, "hours": 3600, "days": 86400, "weeks": 604800, "years": 31536000}
        return V({"const"}, "lit", lit=lit * scale.get(n.unit, 1) if lit is not None else None)

    def x_str(self, n):
        return V({"const"}, "string")

    def x_new(self, n):
        return V(NONE, n.type)

    def x_tuple(self, n):
        elems = [self.ev(i) if i is not None else None for i in n.items]
        return V(union(elems).tags, "", elems=elems)

    def x_array(self, n):
        return V(union([self.ev(i) for i in n.items if i is not None]).tags, "array")

    def x_id(self, n):
        name = n.name
        v = self.fr.env.get(name)
        if v is not None:
            return v
        if name == "this":
            return V({"this"}, self.m.c.name)
        if name == "now":
            return V({"time"}, "uint256")
        if name in ("true", "false"):
            return V({"const"}, "bool", lit=int(name == "true"))
        got = self.m.state(name, self.fr.owner)
        if got:
            if got[1].mutability in ("constant", "immutable"):
                return self.fixed(*got)
            return self.read(n.t, self.place(n))
        return V(NONE, "")

    def fixed(self, sid, var, owner) -> V:
        """Value of a constant or immutable."""
        typ = norm(var.type)
        extra = {"domain"} if re.search(r"domain", var.name, re.I) else set()
        if var.mutability == "immutable":
            return V({"i:" + sid} | extra, typ, ref=sid)
        key = (owner.unit.name, var.token)
        if key not in self.m._const:
            self.m._const[key] = V({"const"}, typ, ref=sid)
            x = owner.unit.lex.texts
            a = var.token + 1
            b = a
            while x[b] not in (";", ""):
                b = owner.unit.lex.match[b] if owner.unit.lex.match[b] > b else b + 1
            node = parse_expr(owner.unit.lex, a + 1, b - 1) if x[a] == "=" and b > a + 1 else None
            if node is not None:
                keep, self.fr = self.fr, Frame(self.fr.fn, owner, owner.unit, 0)
                count, seq = len(self.tr.events), self.seq
                v = self.ev(node)
                del self.tr.events[count:]
                self.seq, self.fr = seq, keep
                self.m._const[key] = V(frozenset(v.tags & {"const", "max:" + typ, "scaled"}) | {"const"} | extra, typ, ref=sid, lit=v.lit)
        v = self.m._const[key]
        return v.but(tags=v.tags | {"scaled"}) if re.search(r"WAD|RAY|PRECISION|SCALE|^ONE|Q\d\d", var.name) else v

    def x_mem(self, n):
        x, name = n.x, n.name
        if x.k == "id" and x.name not in self.fr.env:
            special = {("msg", "sender"): ("sender", "address"), ("msg", "value"): ("value", "uint256"), ("msg", "data"): ("p:msg.data", "bytes"),
                       ("msg", "sig"): ("sig4", "bytes4"), ("tx", "origin"): ("origin", "address"), ("block", "timestamp"): ("time", "uint256"),
                       ("block", "chainid"): ("chainid", "uint256")}.get((x.name, name))
            if special:
                if special[0] == "value":
                    self.emit("msgvalue", n.t)
                return V({special[0]}, special[1])
            if x.name == "block":
                if name == "coinbase":
                    return V({"block", "entropy"}, "address")
                return V({"block", "entropy"} if name in ("difficulty", "prevrandao") else {"block"}, "uint256")
            if x.name == "msg":                                 # msg.gas
                return V(NONE, "uint256")
            if x.name == "tx":
                return V({"const"}, "uint256")
            if self.m.state(x.name, self.fr.owner) is None:
                c = self.p.find(x.name, self.fr.unit)
                if c:
                    got = self.m.state(name, c)
                    if got and got[1].mutability in ("constant", "immutable"):
                        return self.fixed(*got)
                if c or any(x.name in u.enums for u in self.p.units.values()):
                    p = self.place(n)
                    return self.read(n.t, p) if p else V({"const", "enum:" + name}, x.name)
        p = self.place(n)
        if p:
            return self.read(n.t, p)
        sp = self.place(x) if name == "length" else None
        if sp and sp[2].endswith("]"):
            self.emit("read", n.t, id=sp[0], keys=sp[1])
            return V({"s:" + sp[0], "len:" + sp[0]}, "uint256", ref=sp[0], keys=sp[1])
        v = self.ev(x)
        if v.typ.startswith("type:"):
            t = v.typ[5:]
            return V({"const", f"max:{t}"} if name in ("max", "min") else {"const"}, t)
        if name == "balance" and v.typ in ("address", "") or name == "balance" and "this" in v.tags:
            return V({"bal:this" if "this" in v.tags else "bal:other", "eth"}, "uint256")
        if name in ("code", "codehash"):
            return V(v.tags | {"code"}, "bytes")
        if name == "length":
            return V({*v.tags, *("len:" + t[2:] for t in v.tags if t.startswith(("p:", "s:")))} - SHAPES, "uint256")
        if v.fields and name in v.fields:
            return v.fields[name]
        fields = self.p.struct(v.typ, self.fr.unit) if v.typ and not v.typ.startswith("mapping") else {}
        typ = norm(fields.get(name, ""))
        if (not v.tags and not v.typ or v.has("enum:")) and re.match(r"[A-Z]", name):       # Lib.Enum.Member
            return V({"const", "enum:" + name}, "")
        if fields and len(v.tags) == 1 and v.ref is None and v.has("p:"):                   # params.amountOutMin keeps its name
            return V({f"{next(iter(v.tags))}.{name}"}, typ, keys=v.keys)
        return V(v.tags, typ, ref=f"{v.ref}.{name}" if v.ref and name in fields else None, keys=v.keys, call=v.call)

    def x_idx(self, n):
        p = self.place(n)
        if p:
            return self.read(n.t, p)
        v = self.ev(n.x)
        i = self.ev(n.i) if n.i is not None else V()
        typ = mapping_value(v.typ) if v.typ.startswith("mapping") else norm(v.typ[:v.typ.rfind("[")]) if v.typ.endswith("]") else ""
        if v.ref and v.sp:
            return self.read(n.t, (v.ref, (*v.keys, i), typ))
        return V(v.tags, typ or ("bytes" if n.slice else ""), call=v.call)

    def x_cond(self, n):
        c = cond_of(self.ev(n.c))
        self.branches += 1
        branch, outer, out = self.branches, self.path, []
        for arm, node in enumerate((n.a, n.b)):
            self.path = (*outer, (branch, arm))
            self.tr.conds[(branch, arm)] = negate(c) if arm else c
            out.append(self.ev(node))
        self.path = outer
        v = union(out)
        v.fields = {"?": ("cond", c, out)}
        return v

    def x_assign(self, n):
        value = self.ev(n.r)
        op = n.op
        if op != "=":
            old = self.ev(n.l)
            value = self.noted(op[:-1], old, value, n, self.fr.wraps)
            if self.loops and value.lit is not None:
                value = value.but(lit=None)                     # a running total is not a constant
        elif n.r.k == "bin" and n.r.op in "+-" and text_of(n.r.l) == text_of(n.l):
            op = n.r.op + "="                                   # x = x + y is x += y
        if value.fields and "?" in value.fields:
            value = value.but(fields=None)
        if n.l.k == "tuple" and value.call is not None and n.l.items and n.l.items[0] is not None:
            value.call.kept = n.l.items[0].k in ("mem", "idx")      # (results[i].success, ...) = x.call(...)
        cached = (n.r.op + "=", self.fr.env.get(n.r.l.name)) if op == "=" and n.r.k == "bin" and n.r.op in "+-" and n.r.l.k == "id" else ()
        self.write(n.t, n.l, value, op, cached)
        return value

    def x_un(self, n):
        if n.op == "!":
            v = self.ev(n.x)
            return V(v.tags, "bool", cond=negate(cond_of(v)), lit=None if v.lit is None else 1 - bool(v.lit))
        if n.op in ("++", "--"):
            v = self.ev(n.x)
            self.write(n.t, n.x, V(v.tags, v.typ), n.op[0] + "=" if n.x.k != "id" or n.x.name not in self.fr.env else "=")
            return v
        if n.op == "delete":
            self.write(n.t, n.x, V({"const"}, lit=0), "delete")
            return V()
        v = self.ev(n.x)
        return v.but(cond=None, lit=-v.lit if n.op == "-" and v.lit is not None else None)

    def x_bin(self, n):
        op = n.op
        l = self.ev(n.l)
        if op in ("&&", "||"):
            self.branches += 1                                  # the right side is conditional
            outer, self.path = self.path, (*self.path, (self.branches, 0))
            r = self.ev(n.r)
            self.path = outer
            return V((l.tags | r.tags) - SHAPES, "bool", cond=("and" if op == "&&" else "or", [cond_of(l), cond_of(r)]))
        r = self.ev(n.r)
        if op in _NEG:
            if {l.lit, r.lit} & {0, 1} and "bool" in (l.typ, r.typ) and op in ("==", "!="):     # flag == true
                flag, value = (l, r.lit) if r.typ == "bool" and r.lit is not None else (r, l.lit)
                if value is not None:
                    c = cond_of(flag)
                    return V(flag.tags, "bool", cond=c if bool(value) == (op == "==") else negate(c))
            return V(l.tags | r.tags, "bool", cond=("cmp", op, l, r))
        return self.noted(op, l, r, n, self.fr.wraps)

    def noted(self, op: str, l: V, r: V, n: N, wraps: bool) -> V:
        """Arithmetic on caller-chosen numbers, recorded with whether it can wrap around; the result carries ``a:<n>``."""
        out = self.arith(op, l, r, n)
        if op in ("+", "-", "*") and out.lit is None and (l.has("p:") or r.has("p:")):
            e = self.emit("arith", n.t, op=op, l=l, r=r, wraps=wraps, text=text_of(n))
            if wraps:
                out.tags |= {f"a:{e.seq}"}
        return out

    def arith(self, op: str, l: V, r: V, n: N) -> V:
        tags = l.tags | r.tags
        typ = r.typ if l.typ in ("lit", "") else l.typ
        lit = None
        if l.lit is not None and r.lit is not None:
            try:
                lit = {"+": lambda: l.lit + r.lit, "-": lambda: l.lit - r.lit, "*": lambda: l.lit * r.lit, "/": lambda: l.lit // r.lit,
                       "**": lambda: l.lit ** r.lit if abs(l.lit) < 2 ** 40 and 0 <= r.lit < 256 else None}.get(op, lambda: None)()
            except ZeroDivisionError:
                pass
            if lit is not None:
                return V(tags & {"const", "scaled"}, typ, lit=lit)
        if op == "**":
            return V(tags | {"scaled", "const"} if l.lit is not None else tags, typ)
        if op == "-" and "bal:this" in l.tags & r.tags:
            tags |= {"received"}                                # balance after minus balance before
        if op in "+-":
            if "div" in tags and op == "+" and 1 in (l.lit, r.lit):
                tags = tags - {"div"} | {"ceil", "plusc"}
            elif op == "+":
                for a, b in ((l, r), (r, l)):
                    if "const" in a.tags and a.lit != 0 and not a.has("s:") and a.lit is not False and not b.tags <= {"const", "scaled"}:
                        tags |= {"plusc"}
        elif op == "*":
            if "div" in tags:
                self.emit("muldiv", n.t, node=n, l=l, r=r)
            if any(v.lit is not None and v.lit >= 10 ** 4 or "scaled" in v.tags for v in (l, r)):
                tags |= {"scaled"}
        elif op == "/":
            num = getattr(n, "l", None)
            up = num is not None and num.k == "bin" and num.op == "-" and text_of(num.r) == "1" and "+" in text_of(num.l)
            e = self.emit("div", n.t, node=n, num=l, den=r, up=up)
            if pool_ratio(l, r):
                tags |= {"spot:ratio"}
            tags = tags - {"plusc"} | {"ceil" if up else "div", f"d:{e.seq}"}
        elif op == "%":
            self.emit("mod", n.t, l=l, r=r)
            tags |= {"mod"}
        elif op in ("&", ">>", ">>>", "|", "^", "<<"):
            tags |= {"masked"}
        return V(tags, typ)

    # ── calls ────────────────────────────────────────────────────────────────
    def x_opts(self, n):
        return self.ev(n.x)

    def x_call(self, n):
        self.calls.append(n.t)
        v = self.call(n)
        self.calls.pop()
        return v

    def call(self, n: N) -> V:
        f = n.f
        if f.k == "id" and f.name not in self.fr.env:
            return self.call_name(n, f.name)
        if f.k == "mem":
            if f.name == "value" and f.x.k == "mem" and f.x.name == "call" and len(n.args) == 1 and not n.opts:
                return self.call(N("call", n.t, f=f.x, args=[], names=(), opts={"value": n.args[0]}))     # a.call.value(x); sends nothing
            return self.call_member(n, f.x, f.name)
        if f.k == "new":
            args = [self.ev(a) for a in n.args]
            if f.type.endswith("]") or f.type in ("bytes", "string"):
                return V(NONE, f.type)
            self.emit("create", n.t, type=f.type, args=args)
            return V({"new"}, f.type)
        args = [self.ev(a) for a in n.args]
        return V(union([self.ev(f), *args]).tags)

    def named(self, n: N, fn, skip: int = 0) -> list:
        """Argument nodes in parameter order."""
        if n.names and fn is not None:
            order = {p.name: i for i, p in enumerate(fn.params[skip:])}
            return [a for _, a in sorted(zip(n.names, n.args), key=lambda x: order.get(x[0], 99))]
        return n.args

    def call_name(self, n: N, name: str) -> V:
        if name in ("require", "assert"):
            cond = cond_of(self.ev(n.args[0])) if n.args else ("and", [])
            self.check(n.t, cond)
            return V()
        if name == "revert":
            return V()
        if n.names:
            for c, hits in self.m.functions(name, (*self.fr.owner.linear, *self.m.c.linear), len(n.args)):
                n.args, n.names = self.named(n, hits[0]), ()
                break
        args = [self.ev(a) for a in n.args]
        first = args[0] if args else V()
        tags = union(args).tags
        if _ELEMENTARY.match(name) or name == "payable":
            typ = "address" if name == "payable" else norm(name)
            if re.match(r"u?int\d", typ) and "const" not in first.tags and first.typ != "address":
                e = self.emit("cast", n.t, to=typ, v=first)
                return first.but(typ=typ, cond=None, tags=first.tags | {f"k:{e.seq}"})
            return first.but(typ=typ, cond=None)
        if name in ("keccak256", "sha256", "ripemd160", "sha3"):
            return V(tags - SHAPES | {"hash"}, "bytes32")
        if name == "type":
            return V({"const"}, "type:" + norm(text_of(n.args[0]) if n.args else ""))
        if name == "ecrecover":
            self.emit("recover", n.t, digest=first, sig=args[1:], raw=True, signer=None)
            return V({"rec", "ecrec"}, "address")
        if name in ("blockhash", "blobhash"):
            return V({"block", "entropy"}, "bytes32")
        if name in ("selfdestruct", "suicide"):
            self.emit("selfdestruct", n.t, target=first)
            return V()
        if name in ("addmod", "mulmod"):
            return V(tags | {"mod"}, "uint256")
        if name in ("_msgSender", "msgSender", "_msgSenderERC721A"):
            return V({"sender"}, "address")
        if name == "_msgData":
            return V({"p:msg.data"}, "bytes")
        fields = self.p.struct(name, self.fr.unit)
        if fields:
            names = n.names or tuple(fields)
            return V(tags, name, fields=dict(zip(names, args)))
        linear = self.fr.owner.linear if self.fr.owner.kind == "library" else self.m.c.linear
        found = self.m.function(name, args, linear)
        if found:
            return self.invoke(*found, args)
        kind = self.m.kind_of(name, self.fr.unit)
        if kind == "contract" and len(args) == 1:
            return first.but(typ=name, cond=None)
        if kind == "enum":
            return V(tags, name)
        if name in self.p.free:
            unit, fn = self.p.free[name]
            return self.invoke(self.fr.owner, fn, args, unit)
        return self.unknown(n, name, args)

    def unknown(self, n: N, name: str, args: list) -> V:
        """Internal function whose source is missing: known OpenZeppelin names keep their meaning."""
        tags = union(args).tags
        arg = dict(enumerate(args)).get
        if ROLE_NAME.match(name):
            self.check(n.t, ("val", V({"sender", "named:" + name}), True))
        elif name == "_useNonce" or name == "_useCheckedNonce":
            self.emit("read", n.t, id="_nonces", keys=tuple(args))
            self.emit("write", n.t, id="_nonces", keys=tuple(args[:1]), op="+=", value=V(), typ="uint256")
            return V({"s:_nonces"}, "uint256")
        elif name in ("_hashTypedDataV4", "_hashTypedData", "_domainSeparatorV4", "_domainSeparator"):
            return V(tags | {"hash", "domain", "chainid", "this"}, "bytes32")
        elif name in ("_mint", "_safeMint", "_burn", "_transfer", "_safeTransfer"):
            amount = args[-1] if args else V()
            for who, op in ((arg(0), "+=") if "int" in name else (arg(0), "-="), (arg(1), "+=") if "ransfer" in name else (None, "")):
                if who is not None:
                    self.emit("read", n.t, id="_balances", keys=(who,))
                    self.emit("write", n.t, id="_balances", keys=(who,), op=op, value=amount, typ="uint256")
            if "ransfer" not in name:
                self.emit("write", n.t, id="_totalSupply", keys=(), op="+=" if "int" in name else "-=", value=amount, typ="uint256")
            if "_safe" in name:
                self.emit("call", n.t, cls="callback", target=arg(0 if "int" in name else 1) or V(), method="onERC721Received", args=args,
                          value=None, view=False, ttype="", ignored=False)
            return V()
        elif name in ("totalSupply", "balanceOf", "nonces") and len(args) < 2:
            sid = {"totalSupply": "_totalSupply", "balanceOf": "_balances", "nonces": "_nonces"}[name]
            self.emit("read", n.t, id=sid, keys=tuple(args))
            return V({"s:" + sid}, "uint256", ref=sid, keys=tuple(args))
        self.emit("unknown", n.t, name=name, args=args)
        return V(tags - SHAPES | {"u:" + name})

    def call_member(self, n: N, x: N, name: str) -> V:
        env, fr = self.fr.env, self.fr
        if x.k == "id" and x.name not in env:
            if x.name == "abi":
                args = [self.ev(a) for a in n.args]
                return V(union(args).tags - SHAPES | ({"enc"} if "ncode" in name else NONE), "bytes")
            if x.name == "block" and name == "blockhash":
                for a in n.args:
                    self.ev(a)
                return V({"block", "entropy"}, "bytes32")
            if x.name in ("bytes", "string"):                         # bytes.concat
                return V(union([self.ev(a) for a in n.args]).tags, x.name)
            if x.name == "super":
                linear = self.m.c.linear
                args = [self.ev(a) for a in n.args]
                after = linear[linear.index(fr.owner) + 1:] if fr.owner in linear else []
                found = self.m.function(name, args, after)
                return self.invoke(*found, args) if found else self.unknown(n, name, args)
            if self.m.state(x.name, fr.owner) is None and x.name not in ("msg", "block", "this", "tx"):
                if name in ("wrap", "unwrap") and len(n.args) == 1 and x.name in self.p.value_types:
                    return self.ev(n.args[0]).but(typ=x.name if name == "wrap" else norm(self.p.value_types[x.name]))
                owner = self.p.find(x.name, fr.unit)
                if owner is not None or re.match(r"[A-Z]", x.name):
                    return self.call_library(n, owner, name)
        place = self.place(x)
        if place and place[2].endswith("]") and name in ("push", "pop") or place and place[2] == "bytes" and name in ("push", "pop"):
            value = self.ev(n.args[0]) if n.args else V()
            self.emit("write", n.t, id=place[0], keys=place[1], op=name, value=value, typ=place[2])
            return V(NONE, norm(place[2][:place[2].rfind("[")]), ref=place[0], keys=place[1], sp=True)
        recv = self.ev(x)
        typ = recv.typ
        opts = {k: self.ev(v) for k, v in n.opts.items()}
        if name in ("call", "delegatecall", "staticcall", "callcode") and (typ in ("address", "", "lit") or typ.startswith("address")):
            args = [self.ev(a) for a in n.args]
            e = self.emit("call", n.t, cls={"call": "low", "callcode": "delegatecall"}.get(name, name), target=recv, method=name, args=args,
                          value=opts.get("value"), view=name == "staticcall", ttype="", ignored=False)
            tags = {"x:" + name} | ({"bal:this"} if name == "staticcall" and args and "this" in args[0].tags else set())
            return V(tags | ({"x:ok"} if fr.unit.legacy else set()), "", elems=[V({"x:ok"}, "bool", call=e), V(tags, "bytes", call=e)], call=e)
        if name in ("transfer", "send") and len(n.args) == 1 and typ in ("address", ""):
            args = [self.ev(a) for a in n.args]
            e = self.emit("call", n.t, cls="send", target=recv, method=name, args=[], value=args[0], view=False, ttype="", ignored=False)
            return V({"x:ok"}, "bool", call=e)
        kind = self.m.kind_of(typ, fr.unit)
        target = self.p.find(typ, fr.unit) if kind == "contract" else None
        if kind == "contract" and target is None and not re.match(r"I[A-Z]|.*(?:20|721|1155|Token|WETH|Vault)", typ) and any(u.target == typ and self.p.find(u.library, fr.unit) is None
                                                         for un in (fr.unit, *(c.unit for c in self.m.c.linear)) for s in (un.sf, *un.sf.contracts) for u in s.using_for):
            kind = "other"                                           # using AddressLib for Address, both without source
        if kind == "contract":
            known = next(((c, hits) for c, hits in self.m.functions(name, target.linear, len(n.args), body=False)), None) if target else None
            if known or name not in _TOKEN_OPS and not self.attached(name, len(n.args) + 1):
                return self.external(n, recv, name, known, opts)
        args = [self.ev(a) for a in n.args]
        return self.special(n, name, [recv, *args], None) or self.library(n, name, [recv, *args])

    def attached(self, name: str, argc: int):
        """Library function made available on values by ``using ... for``."""
        owner, unit = self.fr.owner, self.fr.unit
        names = [u.library for c in (owner, *owner.linear, *self.m.c.linear) for u in c.sol.using_for] + \
            [u.library for un in (unit, *unit.imports) for u in un.sf.using_for]
        for lib in dict.fromkeys(names):
            if lib.startswith("{"):
                if re.search(r"\b%s\b" % re.escape(name), lib) and name in self.p.free:
                    return self.fr.owner, self.p.free[name][1], self.p.free[name][0]
                continue
            c = self.p.find(lib, unit)
            if c:
                for f in c.sol.functions:
                    if f.name == name and len(f.params) == argc and f.has_body:
                        return c, f, c.unit
        return None

    def library(self, n: N, name: str, args: list) -> V:
        found = self.attached(name, len(args))
        if found:
            return self.invoke(found[0], found[1], args, found[2])
        if name == "balanceOf" and len(args) == 2 and "this" in args[1].tags:      # token variable of a base without source
            return V({"x:balanceOf", "bal:this"}, "uint256")
        self.emit("unknown", n.t, name=name, args=args)
        return V(union(args).tags | {"u:" + name})

    def call_library(self, n: N, owner, name: str) -> V:
        """``Name.f(...)``: a library, a base contract or a name without source."""
        args = [self.ev(a) for a in n.args]
        got = self.special(n, name, args, owner)
        if got is not None:
            return got
        if owner is not None:
            found = self.m.function(name, args, owner.linear)
            if found:
                return self.invoke(*found, args)
            if name in self.p.struct(owner.name, self.fr.unit):
                return V(union(args).tags, name)
        fields = self.p.struct(name, self.fr.unit)
        if fields:
            return V(union(args).tags, name, fields=dict(zip(n.names or tuple(fields), args)))
        if owner is None:
            return self.unknown(n, name, args)
        self.emit("unknown", n.t, name=name, args=args)
        return V(union(args).tags | {"u:" + name})

    def special(self, n: N, name: str, args: list, owner):
        """Helpers whose meaning matters more than their body. ``args`` starts with the receiver."""
        vendor = owner is None or owner.unit.vendor
        recv = args[0] if args else V()
        if recv.sp and recv.ref and re.search(r"Enumerable|BitMap|Counter|Checkpoint|(?:Set|Map|Queue)$", recv.typ):
            keys = (*recv.keys, *args[1:2])
            if name in ("add", "set", "remove", "push", "unset", "increment", "decrement", "pop", "pushBack", "popFront"):
                op = {"add": "push", "push": "push", "pushBack": "push", "increment": "+=", "decrement": "-="}.get(name, "=" if name == "set" else "delete")
                self.emit("write", n.t, id=recv.ref, keys=keys, op=op, value=args[-1] if len(args) > 1 else V({"const"}), typ=recv.typ)
                return V({"x:ok"}, "bool")
            self.emit("read", n.t, id=recv.ref, keys=keys)
            size = {"len:" + recv.ref} if name in ("length", "values") else set()
            return V({"s:" + recv.ref} | size, "bool" if name in ("contains", "get") else "", ref=recv.ref, keys=keys)
        if name in ("add", "sub", "mul", "div", "mod") and len(args) in (2, 3) and re.match(r"u?int\d|lit$|$", recv.typ):     # SafeMath
            return self.noted({"add": "+", "sub": "-", "mul": "*", "div": "/", "mod": "%"}[name], args[0], args[1], n, False)
        if name in _TOKEN_OPS and len(args) >= 2 and not (n.f.k == "mem" and n.f.x.k == "id" and any(n.f.x.name in c.missing for c in self.m.c.linear)):
            self.emit("call", n.t, cls="erc20", target=args[0], method=_TOKEN_OPS[name], args=args[1:], value=None, view=False,
                      ttype=args[0].typ, ignored=False, safe=True)
            return V()
        if name in _ETH_OPS and len(args) == 2:
            self.emit("call", n.t, cls="low", target=args[0], method="call", args=[], value=args[1], view=False, ttype="", ignored=False, safe=True)
            return V()
        if name.startswith("function") and re.match(r"function(?:Call|DelegateCall|StaticCall)", name) and len(args) >= 2:
            cls = "delegatecall" if "Delegate" in name else "staticcall" if "Static" in name else "low"
            self.emit("call", n.t, cls=cls, target=args[0], method=name, args=args[1:2], value=args[2] if "Value" in name and len(args) > 2 else None,
                      view=cls == "staticcall", ttype="", ignored=False, safe=True)
            return V({"x:" + name}, "bytes")
        if name in _RECOVER and len(args) >= 2 and (vendor or self.p.find("ECDSA", self.fr.unit) is owner and owner.unit.vendor):
            if owner is None and self.attached(name, len(args)) and not self.attached(name, len(args))[2].vendor:
                return None
            now = name.startswith("isValid")
            self.emit("recover", n.t, digest=args[1] if now else args[0], sig=args[2:] if now else args[1:], raw=False,
                      signer=args[0] if now else None)
            if name == "tryRecover":
                return V({"rec"}, "", elems=[V({"rec"}, "address"), V({"rec"}, ""), V(NONE, "bytes32")])
            return V({"rec"}, "bool" if now else "address")
        if name in _PROOF and len(args) >= 3 and (owner is not None and "Merkle" in owner.name or owner is None and not self.attached(name, len(args))):
            return V({"proof"}, "bool" if "erify" in name else "bytes32")
        got = _MULDIV.match(name)
        if got and len(args) >= 2:
            up = bool(got.group(1) and got.group(1) != "Down") or any(a.tags & {"enum:Up", "enum:Ceil", "enum:Expand"} for a in args)
            num = union(args[:2] if len(args) > 2 and "iv" in name and "Wad" not in name else args[:1] if "iv" in name else args[:2])
            den = args[2] if len(args) > 2 and "Wad" not in name and "percent" not in name else args[1] if "iv" in name or "Div" in name else V({"const"})
            e = self.emit("div", n.t, node=n, num=num, den=den, up=up)
            ratio = {"spot:ratio"} if pool_ratio(num, den) else set()
            if re.search(r"wad|ray|^[wr](?:mul|div)|percent", name, re.I):
                ratio |= {"scaled"}                              # fixed-point: the precision is kept on purpose
            return V((union(args).tags - {"plusc"}) | ratio | {"ceil" if up else "div", f"d:{e.seq}"}, "uint256")
        if name in ("toEthSignedMessageHash", "toTypedDataHash"):
            return V(union(args).tags | {"hash"} | ({"domain"} if name == "toTypedDataHash" else set()), "bytes32")
        if re.match(r"to(?:U?[iI]nt)\d+$", name) and len(args) == 1:
            return args[0].but(typ=name[2:].lower())
        return None

    def external(self, n: N, recv: V, name: str, known, opts: dict) -> V:
        fn = known[1][0] if known else None
        args = [self.ev(a) for a in self.named(n, fn)]
        target = self.p.find(recv.typ, self.fr.unit)
        view = None
        types: list = []
        if fn is not None:
            if len(known[1]) > 1:
                fn = max(known[1], key=lambda f: sum(norm(p.type) == a.typ for p, a in zip(f.params, args)))
            view = fn.mutability in ("view", "pure") and not (self.fr.unit.legacy and "sender" in recv.tags)     # no STATICCALL before 0.5
            types = [norm(r.type) for r in fn.returns]
        elif target is not None:
            var = next((v for c in target.linear for v in c.sol.state_vars if v.name == name and v.visibility == "public"), None)
            if var is not None:
                view, typ = True, norm(var.type)
                while typ.startswith("mapping") or typ.endswith("]"):
                    typ = mapping_value(typ) if typ.startswith("mapping") else typ[:typ.rfind("[")]
                types = [typ]
        if view is None:                               # no source: judge by name; a noun without arguments is a getter
            view = bool(VIEW_NAME.match(name)) or not args and not opts and target is None and not _ACTS.match(name)
        is_self = recv.tags == {"this"}
        e = self.emit("call", n.t, cls="self" if is_self else "iface", target=recv, method=name, args=args, value=opts.get("value"), view=view,
                      ttype=recv.typ, ignored=False, returns=types if fn is not None else None, params=[p.name for p in fn.params] if fn else [])
        if is_self:
            found = self.m.function(name, args, self.m.c.linear)
            if found:
                return self.invoke(*found, args).but(call=None)
        tags = {"x:" + name}
        if name == "balanceOf" and args:
            who = args[0]
            if "this" in who.tags:
                tags |= {"bal:this"}
            elif "sender" not in who.tags and (not who.has("p:") or re.search(r"pair|pool|amm|lp", " ".join(who.names("p:")), re.I)):
                tags |= {"bal:other"}                                 # balance of a pool, not of a user
        elif name in ("getReserves", "slot0"):
            tags |= {"spot:" + name}
        elif re.match(r"getAmounts?(?:Out|In)|quoteExact|get_dy|calc_withdraw_one_coin", name):
            tags |= {"spot:quote"}
        elif name == "get_virtual_price" or name == "getPoolTokens" and len(types) != 1:       # Balancer v3 returns only the token list
            tags |= {"lp:" + name}
        elif name in ("consult", "observe", "latestAnswer"):
            tags |= {"cl:old" if name == "latestAnswer" else "twap"}
        if name in ("latestRoundData", "getRoundData"):
            elems = [V({"x:" + name, "cl:" + part, f"cl{e.seq}:{part}"}, t, call=e) for part, t in zip(_CL, ("uint80", "int256", "uint256", "uint256", "uint80"))]
            return V(union(elems).tags, "", elems=elems, call=e)
        if view and target is not None:
            made = [c for c in self.p.contracts() if c.kind == "contract" and target in c.linear]
            got = self.m.function(name, args, made[0].linear) if len(made) == 1 and made[0] is not self.m.c else None
            if got:
                tags |= self.m.view_tags(made[0], got[1], got[0])
        if len(types) > 1:
            return V(tags, "", elems=[V(tags, t, call=e) for t in types], call=e)
        return V(tags, types[0] if types else "", call=e)
