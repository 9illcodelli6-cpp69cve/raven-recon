"""Detectors over the traces of one contract (:class:`Analysis`), tuned for few, explainable hits.

Each ``_d_*`` function states what it needs to see and what it deliberately leaves out. Static
evidence is never more than ``firm``: the operator still has to show impact (see the invariant
skeleton in :mod:`.audit`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property

from ...analyzers.base import clip
from .flow import INIT_NAME, LOCK_NAME, ROLE_NAME, V, Model, Trace, cond_tags, cond_values, conjuncts, leaves, norm, operands, text_of
from .project import Contract, Project

SWC = "https://swcregistry.io/docs/SWC-%d"
OZ = "https://docs.openzeppelin.com/"

# id -> (title, CWE, fix, references)
DETECTORS = {
    "reentrancy": ("State is written after a call that hands over control", "CWE-841",
                   "Write state before the external call (checks-effects-interactions) and add nonReentrant to every function that touches the same state.",
                   (SWC % 107,)),
    "cross-function-reentrancy": ("Unguarded function uses state that is stale during an external call", "CWE-841",
                                  "Put the same reentrancy guard on every function that uses the variable, or update it before the call.", (SWC % 107,)),
    "read-only-reentrancy": ("View function returns a stale value during an external call", "CWE-841",
                             "Update the state before the call, or make the view revert while the guard is entered.", (SWC % 107,)),
    "flash-loan-accounting": ("Flash loan can be repaid with a deposit", "CWE-841",
                              "Guard the loan and every deposit path with one reentrancy lock, or pull the repayment with transferFrom.", ()),
    "missing-access-control": ("State-changing function without an authorisation check", "CWE-862",
                               "Restrict the function to the role that is meant to call it.", (SWC % 105,)),
    "inconsistent-guard": ("Variable protected in one function and open in another", "CWE-863",
                           "Apply the same authorisation to every function that writes the variable.", (SWC % 105,)),
    "ineffective-modifier": ("Access modifier never restricts the caller", "CWE-863", "Revert when msg.sender is not authorised.", ()),
    "unprotected-withdrawal": ("Anyone can move assets held by the contract", "CWE-862",
                               "Tie the amount to the caller's own balance or restrict the function.", (SWC % 105,)),
    "arbitrary-from": ("transferFrom with a caller-chosen source", "CWE-862",
                       "Use msg.sender as the source, or verify a signature of the source over this transfer.", ()),
    "self-transfer": ("Transfer to oneself creates balance", "CWE-682", "Use -= and += on storage, or reject from == to.", ()),
    "unprotected-callback": ("Flash-loan or swap callback accepts any caller", "CWE-862",
                             "Require msg.sender to be the expected pool and the initiator to be this contract.", ()),
    "selfdestruct": ("Unprotected selfdestruct", "CWE-284", "Remove it or restrict the caller.", (SWC % 106,)),
    "unprotected-initializer": ("Initializer can be called by anyone or more than once", "CWE-665",
                                "Use the initializer modifier and initialise in the deployment transaction.",
                                (OZ + "upgrades-plugins/writing-upgradeable",)),
    "unprotected-upgrade": ("Upgrade is not authorised", "CWE-862", "Guard _authorizeUpgrade / the implementation setter with the owner role.",
                            (OZ + "contracts/5.x/api/proxy#UUPSUpgradeable",)),
    "implementation-not-locked": ("Implementation contract can be initialised by anyone", "CWE-665",
                                  "Call _disableInitializers() in the constructor.", (OZ + "upgrades-plugins/writing-upgradeable",)),
    "upgradeable-state-init": ("State set at construction is lost behind a proxy", "CWE-665",
                               "Set it in the initializer, or make it constant or immutable.", (OZ + "upgrades-plugins/writing-upgradeable",)),
    "storage-layout": ("Storage layout hazard in an upgradeable hierarchy", "CWE-664",
                       "Keep a __gap in every upgradeable base (or use ERC-7201 storage) and compare layouts before each upgrade.",
                       (OZ + "upgrades-plugins/writing-upgradeable",)),
    "vault-inflation": ("Share price can be inflated by a direct transfer", "CWE-682",
                        "Use virtual shares and assets, mint dead shares on the first deposit, or keep an internal asset counter.",
                        (OZ + "contracts/5.x/erc4626", "https://eips.ethereum.org/EIPS/eip-4626")),
    "spot-price": ("Spot price or spot balance used as a price", "CWE-807",
                   "Use a manipulation-resistant oracle (Chainlink, a long enough TWAP) instead of the current pool state.", ()),
    "oracle-validation": ("Chainlink answer used without validation", "CWE-754",
                          "Check updatedAt against the heartbeat, answer > 0 and, on an L2, the sequencer uptime feed.",
                          ("https://docs.chain.link/data-feeds", "https://docs.chain.link/data-feeds/l2-sequencer-feeds")),
    "signature-replay": ("Signature can be used again", "CWE-294", "Sign an EIP-712 digest with a nonce (marked used), chain id and contract address.",
                         ("https://eips.ethereum.org/EIPS/eip-712", SWC % 121)),
    "ecrecover-zero": ("ecrecover result is not checked against address(0)", "CWE-347", "Reject the zero address or use ECDSA.recover.", (SWC % 117,)),
    "signature-malleability": ("Replay protection keyed by the signature bytes", "CWE-347", "Mark the digest or a nonce as used, not the signature.",
                               (SWC % 117,)),
    "arbitrary-call": ("External call with caller-chosen target and data", "CWE-829",
                       "Allow-list targets and selectors; never call from a contract that holds balances or approvals.", ()),
    "arbitrary-delegatecall": ("delegatecall to a caller-chosen address", "CWE-829", "Only delegatecall to fixed, trusted code.", (SWC % 112,)),
    "unchecked-return": ("Return value of a transfer or call is ignored", "CWE-252", "Use SafeERC20, and check the success flag of low-level calls.",
                         (SWC % 104,)),
    "fee-on-transfer": ("Credited amount is not the received amount", "CWE-682", "Credit the balance difference, or document that such tokens are rejected.", ()),
    "divide-before-multiply": ("Division before multiplication loses precision", "CWE-682", "Multiply first, divide last.", ()),
    "rounding-direction": ("Rounding favours the caller", "CWE-682", "Round shares to burn and assets to collect up, shares to mint and assets to pay down.",
                           ("https://eips.ethereum.org/EIPS/eip-4626",)),
    "unsafe-downcast": ("Narrowing cast can truncate", "CWE-681", "Use SafeCast or bound the value first.", ()),
    "missing-slippage": ("Trade without a minimum output", "CWE-754", "Take the minimum output from the caller (computed off-chain).", ()),
    "missing-deadline": ("Trade deadline has no effect", "CWE-754", "Take the deadline from the caller.", ()),
    "msg-value-reuse": ("msg.value is used more than once", "CWE-682", "Track the remaining value outside the loop.", ()),
    "unbounded-loop": ("Loop over an array that anyone can grow", "CWE-834", "Cap the array, page the loop, or let users pull.", (SWC % 128,)),
    "tx-origin": ("tx.origin used for authorisation", "CWE-477", "Use msg.sender.", (SWC % 115,)),
    "weak-randomness": ("Predictable randomness", "CWE-338", "Use a VRF or commit-reveal.", (SWC % 120,)),
    "accounting-asymmetry": ("Paired functions update different variables", "CWE-682", "Undo on exit everything that entry changed.", ()),
    "shadowed-state": ("State variable declared twice in the hierarchy", "CWE-710", "Rename or remove one of them.", (SWC % 119,)),
    "integer-overflow": ("Arithmetic can wrap around", "CWE-190", "Compile with Solidity 0.8 or later, use SafeMath, or bound the operands first.", (SWC % 101,)),
    "storage-write": ("Caller can write to any storage slot", "CWE-123", "Never let callers set an array length; check length > 0 before shrinking.", (SWC % 124,)),
    "storage-pointer": ("Uninitialised storage pointer overwrites state", "CWE-824", "Declare the local variable as memory or assign it before use.", (SWC % 109,)),
    "missing-debit": ("Balance is paid out and never reduced", "CWE-840", "Clear or reduce the balance before the transfer.", ()),
    "push-payment": ("One failing receiver blocks the function", "CWE-703", "Record the amount owed and let each receiver withdraw it.", (SWC % 113,)),
    "strict-balance": ("Exact comparison with the contract's own balance", "CWE-670", "Use >= or internal accounting; anyone can send tokens or force ether in.", (SWC % 132,)),
    "flash-vote": ("Voting power is read at the current moment", "CWE-841", "Read votes at a past block (getPastVotes) or lock the tokens.", ()),
    "missing-event": ("Privileged change without an event", "CWE-778", "Emit an event.", ()),
    "zero-address": ("Address parameter stored without a zero check", "CWE-20", "Reject address(0).", ()),
}


@dataclass
class Hit:
    kind: str
    severity: str
    confidence: str
    unit: object
    tok: int
    where: str                       # Contract.function
    evidence: str
    title: str = ""
    detail: dict = field(default_factory=dict)

    @property
    def line(self) -> int:
        return self.unit.line(self.tok)


def overlap(a: str, b: str) -> bool:
    """Same storage variable, or one is a field of the other."""
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


def meets(a: set, b: set) -> bool:
    """Shared parameter, also between a struct and one of its fields."""
    return any(overlap(x, y) for x in a for y in b)


def user(v: V) -> bool:
    return v is not None and (v.has("p:") or "sender" in v.tags)


def _bits(t: str) -> int:
    m = re.fullmatch(r"u?int(\d+)", t)
    return int(m.group(1)) if m else 0


_ROLEISH = re.compile(r"Owner|Admin|Gov|Operator|Minter|Keeper|Role|Auth|Manager|Guardian|Controller|DAO|Dao|Deployer|Multisig")
_SETTER = re.compile(r"_?(?:set|update|change|configure|add|remove|enable|disable|pause|unpause|grant|revoke|assign|register|toggle|transferOwner)")


class Analysis:
    """Traces of all entry points of one contract, plus who may write what."""

    def __init__(self, project: Project, contract: Contract, budget: list):
        self.p, self.c, self.m = project, contract, Model(project, contract, budget)
        self.hits: list = []
        every = [self.m.trace(o, f) for o, f in self.m.entry_points()]
        self.every = self.traces = [t for t in every if t.mutating]
        self.views = [t for t in every if not t.mutating]
        self.ctors = [self.m.trace(c, f) for c in contract.linear for f in c.sol.functions if f.kind == "constructor" and f.has_body]
        self._labels: dict = {}
        self.flags: set = set()
        self.counted = {w.id for t in every for w in t.of("write") if w.op in ("+=", "-=")}        # balances, not memberships
        self._branchy: dict = {}
        self.self_service: set = set()
        # a mapping[msg.sender] check is a role only if callers cannot put themselves into the mapping
        refs = {lab[5:] for t in self.traces for _, labs in self.labels(t) for lab in labs if lab.startswith("role:")}
        for t in self.traces:
            for w in t.of("write"):
                if w.id in refs and w.keys and any("sender" in k.tags for k in w.keys) and w.op != "delete" and w.value.lit != 0 \
                        and not self.guarded(t, w, skip=w.id):
                    self.self_service.add(w.id)
        self._labels.clear()
        self._branchy.clear()
        self.writers: dict = {}
        for t in self.traces:
            for w in t.of("write"):
                self.writers.setdefault(w.id, []).append((t, w))
        # inCall = true; _; inCall = false around a guarded function: code that requires the flag runs under that guard
        for sid, rows in self.writers.items():
            if sid in self.m.vars and norm(self.m.vars[sid][0].type) == "bool" and any(w.value.lit for _, w in rows) and all(
                    any(x.startswith(("role:", "once:", "proof", "sig")) for x in self.at(t)) and (w.value.lit == 0 or any(x is t and y.seq > w.seq and y.value.lit == 0 for x, y in rows)) for t, w in rows):
                self.flags.add(sid)
        if self.flags:
            self._labels.clear()
            self._branchy.clear()

    # ── who may call ─────────────────────────────────────────────────────────
    def atom(self, a: tuple) -> str:
        """Meaning of one condition as an authorisation check, "" when it is none."""
        if a[0] == "val":
            v = a[1]
            if a[2] and v.call is not None and re.match(r"_?(?:verify|validate|isValid|prove)", v.call.method) and v.call.args:
                return "proof"                                       # verifier contract said yes
            if a[2] and v.ref and any("rec" in k.tags for k in v.keys):
                return "sig"                                         # isSigner[recovered]
            if "proof" in v.tags or "rec" in v.tags:
                return ("proof" if "proof" in v.tags else "sig") if a[2] else ""
            if not a[2]:
                return ""
            if v.ref in self.flags:
                return "role:" + v.ref
            if "asmauth" in v.tags or v.has("named:"):
                return "role:" + (min(v.names("named:"), default="assembly"))
            if v.has("u:") and "sender" in v.tags:                    # helper without source, asked about the caller
                return ("object:" if v.has("p:") else "role:") + min(v.names("u:"))
            args = v.call.args if v.call is not None else v.keys if v.ref else ()
            if not any("sender" in x.tags for x in args) or v.call is not None and not v.call.view and not ROLE_NAME.match(v.call.method):
                return ""                                            # require(token.transfer(msg.sender, x)) authorises nobody
            other = any(x.has("p:") for x in args if "sender" not in x.tags)
            name = f"{v.call.target.ref or 'external'}.{v.call.method}" if v.call is not None else v.ref
            return ("object:" if other or name in self.self_service else "role:") + name
        _, op, l, r = a
        if op == "==" and ("rec" in l.tags or "rec" in r.tags):
            return "" if 0 in (l.lit, r.lit) else "sig"
        if "proof" in l.tags | r.tags:
            return "proof" if op == "==" else ""
        for s, o in ((l, r), (r, l)):
            if op in ("!=", ">") and s.ref and o.lit == 0 and any("rec" in k.tags for k in s.keys):
                return "sig"
            if op in ("!=", ">", ">=") and s.ref and any("p:msg.data" in k.tags for k in s.keys) and s is l:
                return "role:" + s.ref                               # executableAt[msg.data]: this exact call was scheduled before
            if op == "==" and (o.ref or o.has("i:")) and any(re.search(r"sender|caller", x, re.I) for x in s.names("x:") | s.names("u:")):
                return "role:" + (o.ref or min(o.names("i:")))       # the account on the other side of a bridge
        if op == "==" and any("hash" in x.tags and x.has("p:") and (y.has("s:") or y.has("x:") or y.has("i:")) for x, y in ((l, r), (r, l))):
            return "proof"                                           # inclusion or preimage check against stored data
        for s, o in ((l, r), (r, l)):
            if op == "==" and "origin" in s.tags and o.ref:
                return "object:tx.origin"                            # weak, reported by its own detector
            if op == "==" and "sender" in s.tags and not s.has("x:") and not s.ref:
                if o.lit == 0:
                    return ""
                if "origin" in o.tags:
                    return "eoa"
                if "this" in o.tags:
                    return "role:self"
                if o.call is not None:
                    return ("object:" if any(x.has("p:") for x in o.call.args) else "role:") + f"{o.call.target.ref or 'external'}.{o.call.method}"
                if o.ref:
                    return ("object:" if any(k.has("p:") or "sender" in k.tags for k in o.keys) else "role:") + o.ref
                if o.has("p:"):
                    return "object:param"
                return "role:" + min(o.names("s:"), default=min((x + "()" for x in o.names("u:")), default="fixed address"))
            if s.ref and any("sender" in k.tags for k in s.keys):
                if op == "==" and o.lit not in (0, None) and not any(k.has("p:") for k in s.keys) and s.ref not in self.self_service:
                    return "role:" + s.ref                           # wards[msg.sender] == 1
                if op in ("!=", ">") and o.lit == 0 and len(s.keys) == 1 and s is l and (
                        s.typ == "address" or s.typ.startswith("uint") and s.ref not in self.counted) and s.ref not in self.self_service:
                    return "role:" + s.ref                           # owners[msg.sender] != address(0)
                if op == "==" and any(t.startswith("enum:") for t in o.tags) and s.ref not in self.self_service:
                    return "role:" + s.ref
                return "object:" + s.ref
            if s.call is not None and any("sender" in x.tags for x in s.call.args):
                return "object:" + s.call.method
        return ""

    def labels(self, t: Trace) -> list:
        """``(check event, labels)`` for every authorisation-like check in a trace."""
        if id(t) in self._labels:
            return self._labels[id(t)]
        out = []
        mine: set = set()                      # state read under msg.sender: a check on it may be an authorisation
        for e in t.events:
            if e.kind == "read" and any("sender" in k.tags for k in e.keys):
                mine.add("s:" + e.id)
            if e.kind == "mod_":
                labs = set()
                if INIT_NAME.match(e.name):
                    labs.add("once:initializer")
                if LOCK_NAME.search(e.name):
                    labs.add("lock")
                if (not e.known or e.trusted) and ROLE_NAME.match(e.name) and not INIT_NAME.match(e.name) and e.name not in ("onlyProxy", "onlyDelegateCall"):
                    labs.add("role:" + e.name)
                if labs:
                    out.append((e, labs))
            elif e.kind == "check":
                labs = self.cond_labels(t, e.cond)
                gate = self.gate(e) if labs <= {"maybe"} else ""
                if gate and any(l[0] == "val" and l[2] and (any(x.startswith("s:slot:") for x in l[1].tags) or "sender" in l[1].tags and l[1].has("x:"))
                                for l in conjuncts(e.cond)):
                    labs = {"role:" + gate}                          # authorised := sload(slot) in a modifier that says so
                if not labs and mine & cond_tags(e.cond):
                    labs = {"maybe"}
                if labs:
                    out.append((e, labs))
        self._labels[id(t)] = out
        return out

    @staticmethod
    def gate(e) -> str:
        """Name of the role modifier a check belongs to, also through the functions it calls."""
        f = e.frame
        while f is not None:
            if not hasattr(f.fn, "mutability"):
                return f.fn.name if ROLE_NAME.match(f.fn.name) else ""
            f = f.caller
        return ""

    def cond_labels(self, t: Trace, cond: tuple) -> set:
        def meaning(c) -> set:
            if c[0] == "and":
                return set().union(*map(meaning, c[1]))
            if c[0] == "or":                                         # every alternative must be an authorisation
                alts = [meaning(x) for x in c[1] if not never(x)]
                got = set().union(*alts)
                return got if all(alts) else {"maybe"} if got else set()
            return {self.atom(c)} - {""}

        def never(c) -> bool:                                        # msg.sender == address(0)
            return c[0] == "cmp" and c[1] == "==" and any("sender" in x.tags and y.lit == 0 for x, y in ((c[2], c[3]), (c[3], c[2])))
        labs = set()
        for c in conjuncts(cond):
            labs |= meaning(c)
            if c[0] in ("val", "cmp"):                               # one-shot flag: !done / owner == address(0)
                v = c[1] if c[0] == "val" and not c[2] else None
                if c[0] == "cmp" and (c[1] in ("==", "<") or c[1] == "<=" and c[3].lit == 0):
                    v = c[2] if c[3].lit in (0, 1) else c[3] if c[2].lit == 0 else None
                if v is not None and v.ref and not v.keys and any(overlap(w.id, v.ref) and not w.keys and w.value.lit != 0 for w in t.of("write")) \
                        and not any(w.id == v.ref and w.value.lit == 0 for w in t.of("write")):                # reset at the end: a lock
                    labs.add("once:" + v.ref)
                for s, o in ((c[2], c[3]), (c[3], c[2])) if c[0] == "cmp" and c[1] == "==" else ():    # require(state == New); state = Open
                    at = {x for x in o.tags if x.startswith("enum:")}
                    if s.ref and not s.keys and at and any(w.id == s.ref and not w.value.tags & at for w in t.of("write")) \
                            and not any(w.id == s.ref and w.value.tags & at for x in self.every for w in x.of("write")):
                        labs.add("once:" + s.ref)
        return labs

    def at(self, t: Trace, e=None) -> set:
        """Labels of the checks that hold whenever ``e`` runs (the whole trace without ``e``)."""
        out: set = set()
        for c, labs in self.labels(t):
            if labs & {"sig", "proof"} and (e is None or c.seq < e.seq):
                out |= labs                                  # usually one branch per signer type
            elif e is None:
                out |= labs if not c.path else {"maybe"}
            elif t.dominates(c, e):
                out |= labs
            elif any("object" in x or "role" in x for x in labs):
                out.add("maybe")
        if not any(x.startswith("role:") for x in out) and self.branchy(t):
            out.add("maybe")
        for arm in e.path if e is not None else ():
            if arm in t.conds:
                out |= self.cond_labels(t, t.conds[arm])
        return out

    def branchy(self, t: Trace) -> bool:
        """Some branch depends on who calls (a role tested inside a loop, an m-of-n confirmation)."""
        if id(t) not in self._branchy:
            self._branchy[id(t)] = any(x.startswith("role:") for c in t.conds.values() for x in self.cond_labels(t, c))
        return self._branchy[id(t)]

    def guarded(self, t: Trace, e=None, skip: str = "") -> bool:
        """A role or a one-shot initializer protects ``e``."""
        return any(x.startswith(("role:", "once:")) and x[5:] != skip for x in self.at(t, e))

    def own(self, t: Trace, e=None) -> bool:
        """Protected, or bound to the caller's own object, a signature or a proof."""
        return bool(self.at(t, e) - {"lock", "eoa"})

    @cached_property
    def roles(self) -> dict:
        """role label -> entry points it protects"""
        out: dict = {}
        for t in self.traces:
            for lab in sorted(self.at(t)):
                if lab.startswith("role:"):
                    out.setdefault(lab[5:], []).append(t.name)
        return out

    def locks(self, t: Trace) -> set:
        """Lock variables of a trace; {"*"} when a guard is recognised by name."""
        out = {"*"} if any("lock" in labs for _, labs in self.labels(t)) else set()
        checked: set = set()
        taken: dict = {}
        for e in t.events:
            if e.kind == "asmlock" and not e.path:
                out.add("*")
            elif e.kind == "check":
                checked |= {v.ref for v in cond_values(e.cond) if v.ref and not v.keys}
            elif e.kind == "write" and not e.keys and e.id in checked:
                if e.id in taken:
                    out.add(e.id)
                elif e.value.tags <= {"const"}:
                    taken[e.id] = e
        return out

    def control(self, sid: str) -> str:
        """Who decides the content of a state variable: fixed, admin or user."""
        rows = [(t, w) for k, ws in self.writers.items() if overlap(k, sid) for t, w in ws]
        if not rows:
            return "fixed"
        if any(user(w.value) and not any(x.startswith(("role:", "once:", "maybe")) for x in self.at(t, w)) for t, w in rows):
            return "user"
        return "admin"

    def source(self, v: V, t: Trace = None, e=None) -> str:
        """Who chooses a value: user, admin, fixed, external or unknown."""
        if v is None:
            return "unknown"
        if "hash" in v.tags:
            return "fixed"                                   # CREATE2 address derived from its inputs
        if user(v):
            names = v.names("p:")
            if t is not None and names and "sender" not in v.tags and self.listed(t, names, e):
                return "admin"
            return "user"
        got = [self.control(s) for s in v.names("s:")]
        if got:
            return "user" if "user" in got else "admin" if "admin" in got else "fixed"
        if v.has("i:") or v.tags <= {"const", "this"} and v.tags:
            return "fixed"
        return "external" if v.has("x:") or "new" in v.tags else "unknown"

    def listed(self, t: Trace, names: set, e=None) -> bool:
        """A check ties parameter ``names`` to an allow-list, a stored value or a fixed value."""
        for c in t.of("check"):
            if e is not None and not t.dominates(c, e):
                continue
            if self.committed(t, c, names):
                return True
            for a in conjuncts(c.cond):
                if a[0] == "val" and a[2] and a[1].ref and any(k.names("p:") & names for k in a[1].keys):
                    return True
                if a[0] == "val" and a[2] and a[1].call is not None and a[1].call.view and any(x.names("p:") & names for x in a[1].call.args):
                    return True
                if a[0] == "cmp":
                    for l, r in ((a[2], a[3]), (a[3], a[2])):
                        if a[1] == "==" and l.names("p:") & names and not user(r) and r.lit != 0:
                            return True
                        if l.ref and any(k.names("p:") & names for k in l.keys) and (a[1] in ("!=", ">") and r.lit == 0 or a[1] == "=="):
                            return True                              # pools[token].id != 0
        return False

    @staticmethod
    def committed(t: Trace, c, names: set) -> bool:
        """Check ``c`` looks at state stored under a hash of ``names`` (a queued operation, an order)."""
        tags = cond_tags(c.cond)
        return any(r.seq < c.seq and "s:" + r.id in tags and any("hash" in k.tags and meets(k.names("p:"), names) for k in r.keys) for r in t.of("read"))

    # ── asset flow ───────────────────────────────────────────────────────────
    @staticmethod
    def flow(e):
        """``(direction, kind, token, from, to, amount)`` of a token or ether transfer, else None."""
        if e.kind != "call":
            return None
        if e.cls in ("low", "send") and e.value is not None and e.value.lit != 0:
            return "out", "eth", None, None, e.target, e.value
        if e.cls == "iface" and e.value is not None and e.value.lit != 0 and not e.args and e.method != "deposit":      # not WETH.deposit
            return "out", "eth", None, None, e.target, e.value
        if e.cls not in ("iface", "erc20"):
            return None
        a = e.args
        kind = "nft" if re.search(r"721|1155|NFT|Nft", e.ttype) or len(a) > 3 else "token"
        if e.method == "transfer" and len(a) == 2:
            return "out", "token", e.target, None, a[0], a[1]
        if e.method == "transferFrom" and len(a) == 3 or e.method == "safeTransferFrom" and len(a) >= 3:
            if e.cls == "iface" and e.method == "safeTransferFrom":
                kind = "nft"
            way = "in" if "this" in a[1].tags else "out" if "this" in a[0].tags else "move"
            return way, kind, e.target, a[0], a[1], a[2]
        if e.method == "mint" and len(a) == 2:
            return "mint", "token", e.target, None, a[0], a[1]
        return None

    def flows(self, t: Trace, way: str = "") -> list:
        return [(e, f) for e in t.of("call") for f in [self.flow(e)] if f and (not way or f[0] == way)]

    def pays_in(self, t: Trace) -> bool:
        return bool(self.flows(t, "in")) or bool(self.flows(t, "move")) or any(
            "value" in cond_tags(c.cond) for c in t.of("check")) or any("value" in w.value.tags for w in t.of("write"))

    def handover(self, t: Trace, e) -> str:
        """How strongly a call gives the *caller of the entry point* a chance to run code: strong, token or ""."""
        if e.view or e.cls in ("send", "staticcall", "self") or self.guarded(t, e):
            return ""
        flow = self.flow(e)
        if e.cls == "callback":
            return "strong" if user(e.args[0]) or not e.args[0].tags <= {"const"} else ""
        if flow and flow[1] == "nft":
            return "strong" if "safe" in e.method and flow[0] != "in" and self.source(flow[4], t, e) in ("user", "unknown") else ""
        src = self.source(e.target, t, e)
        if flow and flow[1] == "token":
            return "strong" if src == "user" and e.target.has("p:") else "token"
        if e.cls == "delegatecall":
            return ""
        return "strong" if src == "user" else ""

    # ── reporting ────────────────────────────────────────────────────────────
    def hit(self, kind: str, severity: str, confidence: str, t: Trace, e, evidence: str, title: str = "", where: str = "", **detail) -> None:
        """Record a hit at ``e``, or at the project code that led there when ``e`` sits in a library."""
        frame, tok = e.frame, e.tok
        pure = kind in ("divide-before-multiply", "spot-price", "unsafe-downcast", "rounding-direction", "vault-inflation")     # not in a math helper
        while (frame.unit.vendor or pure and getattr(frame.fn, "mutability", "") == "pure") and frame.caller is not None:
            tok, frame = frame.call_tok, frame.caller
        if frame.unit.vendor or frame.unit.skip:
            return
        if t.name in self.p.borrowed and kind in ("unprotected-withdrawal", "arbitrary-call", "arbitrary-from", "arbitrary-delegatecall"):
            severity, confidence, evidence = "low", "tentative", evidence + "; the project runs this function by delegatecall, where the caller's own checks apply"
        detail["function"] = t.label
        self.hits.append(Hit(kind, severity, confidence, frame.unit, tok, where or t.label, evidence, title, detail))

    def declared(self, kind: str, severity: str, confidence: str, c: Contract, tok: int, name: str, evidence: str, **detail) -> None:
        if not (c.unit.vendor or c.unit.skip):
            self.hits.append(Hit(kind, severity, confidence, c.unit, tok, f"{c.name}.{name}", evidence, detail=detail))

    def run(self) -> list:
        for fn in _ALL:
            fn(self)
        return self.hits


def _var(w) -> str:
    return w.id + ("[...]" if w.keys else "")


def _names(rows) -> str:
    return ", ".join(sorted(set(rows))[:6])


# ── reentrancy ───────────────────────────────────────────────────────────────

def call(c) -> str:
    return f"{c.method}() at line {c.line}"


def _d_reentrancy(a: Analysis) -> None:
    """Call that hands control to the caller, then a write to state that was read before it.

    Left out: guarded functions (reported only when an unguarded function shares the state),
    admin functions, 2300-gas transfers, view calls, calls to trusted contracts, and state that
    was already updated before the call (a later write then only corrects it).
    """
    locks = {id(t): a.locks(t) for t in a.traces}
    for t in a.traces:
        lock, reads, writes = locks[id(t)], [r for r in t.of("read") if not r.pointer], t.of("write")[:600]
        checks = [(k, cond_tags(k.cond)) for k in t.of("check")]
        for c in t.of("call")[:80]:
            power = a.handover(t, c)
            if not power or c.method in ("approve", "permit", "decimals"):
                continue
            flow = a.flow(c)
            own_key = c.target.names("p:") if flow and flow[1] == "token" else set()      # a hostile token only spoils its own entry
            if lock and any("." in x and x.rpartition(".")[0] in k.names("p:") for x in c.target.names("p:") for w in writes for k in w.keys if "hash" in k.tags):
                continue                     # pools[hash(key)] and key.hooks: the callee belongs to that entry
            read = {r.id for r in reads if r.seq < c.seq}
            later = []
            for w in writes:
                if w.id in lock or w.id.startswith("slot:") or not t.reaches(c, w) or any(w.id == x.id and w.path == x.path for x in later):
                    continue
                if any(b.seq < c.seq and overlap(b.id, w.id) and t.reaches(b, c) for b in writes):
                    continue
                if any(c.seq < k.seq and "s:" + w.id in tags and t.dominates(k, w) for k, tags in checks):
                    continue                     # the state is checked again after the call
                later.append(w)
                if len(later) >= 12:
                    break
            if not lock and power == "strong" and c.loops and not later:
                limits = [(k, l[2].tags | l[3].tags) for k, _ in checks if k.loops != c.loops
                          for l in leaves(k.cond) if l[0] == "cmp" and l[1] not in ("==", "!=")]
                turn = [w for w in writes if w.op == "+=" and any(user(k) for k in w.keys) and w.loops == c.loops and w.seq < c.seq
                        and any(k.seq < w.seq and "s:" + w.id in tags for k, tags in limits)]
                if turn:
                    a.hit("reentrancy", "medium", "firm", t, c, f"{call(c)} hands over control in every iteration, but the limit on {_names(w.id for w in turn)} was checked "
                          "only once before the loop", title="Limit checked before a loop that calls back", state=sorted({w.id for w in turn}))
            if not later:
                continue
            stale = [w for w in later if any(overlap(r, w.id) for r in read) and not (
                w.op == "=" and w.keys and w.value.has("p:") and not w.value.has("s:"))]                  # a fresh record built from the arguments
            if own_key and all(any(k.names("p:") & own_key for k in w.keys) for w in later):
                power = "token"
            names = sorted({w.id for w in later})
            others = [o for o in a.traces if o is not t and not locks[id(o)] and not a.guarded(o)
                      and (o.of("write") or a.flows(o) or any(not x.view for x in o.of("call")))
                      and any(overlap(r.id, w.id) for r in o.of("read") if not r.pointer for w in later)]
            if not lock:
                if power == "token" and not (stale and flow and flow[0] == "out"):
                    continue                     # token hooks matter only when the stale state pays out
                if stale:
                    sev, conf = ("low", "tentative") if power != "strong" else ("high", "firm") if flow or user(c.target) else ("medium", "tentative")
                    a.hit("reentrancy", sev, conf, t, c, f"{call(c)} runs before the write to {_names(w.id for w in stale)} (line {stale[0].line}), "
                          "which was read before the call; no reentrancy guard" + ("" if power == "strong" else " (needs a token with transfer hooks)"),
                          state=names, write_line=stale[0].line, also_reachable=[o.name for o in others][:10])
                elif others and power == "strong" and flow and flow[0] == "out" and any(w.op in ("-=", "delete") for w in later):
                    a.hit("cross-function-reentrancy", "medium", "tentative", t, c,
                          f"{call(c)} runs before the write to {_names(names)}; {_names(o.name for o in others)} reads it and has no guard",
                          state=names, reachable=[o.name for o in others][:10])
                continue
            if power == "strong" and others and any(w.op != "+=" or w in stale for w in later):
                a.hit("cross-function-reentrancy", "medium", "firm", t, c,
                      f"{t.name} is guarded, but {_names(o.name for o in others)} has no guard and uses {_names(names)}, written only after {call(c)}",
                      state=names, reachable=[o.name for o in others][:10])
        # views: price-like (they divide) and built on state that is written after the call
        for c in t.of("call")[:80]:
            if a.handover(t, c) != "strong":
                continue
            early = {b.id for b in writes if b.seq < c.seq}
            later = {w.id for w in writes if w.id not in lock and w.id not in early and not w.id.startswith("slot:") and t.reaches(c, w)}
            moved = a.flow(c) is not None or any(e.seq < c.seq for e, _ in a.flows(t))
            for view in a.views:
                used = {r.id for r in view.of("read") if not r.pointer}
                hit = {w for w in later if any(overlap(w, u) for u in used)}
                if hit and moved and lock and view.of("div") and not a.locks(view):
                    a.hit("read-only-reentrancy", "medium", "tentative", t, c,
                          f"during {c.method}() at line {c.line}, {view.name}() still sees the old {_names(hit)}; integrators that price with it can be misled",
                          view=view.name, state=sorted(hit))
                    break


# ── access control ───────────────────────────────────────────────────────────

def _d_access(a: Analysis) -> None:
    """Unprotected writes judged against the contract's own rules: variables used in role checks,
    variables that sibling functions write only under a role, and assets leaving the contract.

    Left out: writes keyed by msg.sender, values derived from state or time, functions that check a
    signature, a proof or ownership of the object, and paid mints.
    """
    role_vars = {r for r in a.roles if r in a.m.vars or r.partition(".")[0] in a.m.vars or "." in r and not r.endswith(")")}
    targets = {s for t in (*a.traces, *a.views) for c in t.of("call") for s in c.target.names("s:")}
    for t in a.traces:
        if t.fn.kind in ("receive", "fallback") or re.match(r"_{0,2}(?:re)?init|finali[sz]eUpgrade", t.name, re.I):
            continue
        seen: set = set()
        locks = a.locks(t)
        ledger = any("sender" in k.tags for e in t.of("read", "write") for k in e.keys)       # works on the caller's own entries
        for w in t.of("write"):
            if w.id in seen or re.match(r"slot:(?![A-Z_]{4})", w.id) or getattr(w, "immutable", False):
                continue
            labs = a.at(t, w)
            if labs - {"lock", "eoa"}:
                continue
            keyed_self = any("sender" in k.tags for k in w.keys)
            guarded = [(g, x) for g, x in a.writers.get(w.id, ()) if g is not t
                       and any(l.startswith("role:") for l in a.at(g, x)) and (x.op == "=" or x.op == "delete" or x.op == w.op)]
            direct = w.op in ("=", "delete", "push")
            if w.id in role_vars and "sender" in w.value.tags and (a.pays_in(t) or w.path):
                continue                                             # highest bidder, winner: a position anyone can earn
            key_names = set().union(set(), *(k.names("p:") for k in w.keys))
            if w.id in role_vars and direct and not (key_names and any(_about(c, key_names) for c in t.of("check"))) and (
                    user(w.value) or w.value.tags <= {"const"} and any(user(k) for k in w.keys)):
                seen.add(w.id)
                a.hit("missing-access-control", "high", "firm", t, w, f"{t.name}() lets any caller write {_var(w)}, which the role checks of "
                      f"{_names(a.roles.get(w.id, []))} rely on", state=w.id, guarded_elsewhere=sorted({g.name for g, _ in guarded}))
                continue
            if keyed_self or not direct or "sender" in w.value.tags or w.keys and ledger:
                continue
            chosen = w.value.has("p:") or any(k.has("p:") for k in w.keys) and w.value.tags <= {"const"}
            flag = w.value.tags <= {"const"} and not w.keys
            if w.id in locks:
                continue
            names = w.value.names("p:").union(*(k.names("p:") for k in w.keys))
            conditional = any(_about(c, names) or a.committed(t, c, names) for c in t.of("check"))
            if not names:                                 # a flag: any condition on stored data about a parameter, or on time
                conditional = any("time" in cond_tags(c.cond) or any("s:" + r.id in cond_tags(c.cond) and any(k.has("p:") for k in r.keys)
                                                                     for r in t.of("read")) for c in t.of("check"))
            if w.keys and w.op == "=" and w.typ and w.id in targets and w.value.has("p:") and not any(k.tags & {"hash", "new"} for k in w.keys) and not conditional \
                    and not a.pays_in(t) and not any(f for _, f in a.flows(t)):
                seen.add(w.id)
                a.hit("missing-access-control", "high", "firm", t, w, f"{t.name}() lets any caller choose {_var(w)}, which the contract calls into", state=w.id)
                continue
            if guarded and (chosen or flag) and not conditional and not a.pays_in(t) and (w.op != "push" or any(x.op == "push" for _, x in guarded)):
                seen.add(w.id)
                mild = flag and w.value.lit == 0 or any(l[0] == "val" and not l[2] and l[1].ref == w.id for c in t.of("check") for l in conjuncts(c.cond))
                a.hit("inconsistent-guard", *(("medium", "tentative") if mild else ("high", "firm")), t, w,
                      f"{t.name}() writes {_var(w)} without authorisation, {_names(g.name for g, _ in guarded)} writes it under "
                      f"{_names(l[5:] for g, x in guarded for l in a.at(g, x) if l.startswith('role:'))}",
                      state=w.id, guarded_elsewhere=sorted({g.name for g, _ in guarded}))
            elif chosen and not conditional and not w.keys and w.op == "=" and not a.pays_in(t) and not w.value.names("s:"):
                seen.add(w.id)
                address = w.id in targets or w.typ == "address" and bool(re.fullmatch(r"_?(?:owner|admin|governor|governance|operator|minter)", w.id, re.I))
                strong = address or bool(_SETTER.match(t.name)) and bool(a.roles)
                if not (strong or a.roles):
                    continue
                a.hit("missing-access-control", "high" if address else "medium" if strong else "low", "firm" if strong else "tentative", t, w,
                      f"{t.name}() lets any caller set {w.id}" + (", which the contract calls into" if w.id in targets else ""), state=w.id)
        _mint(a, t)
        _debit(a, t)
        _payout(a, t)
        for s in t.of("selfdestruct"):
            if not a.own(t, s):
                a.hit("selfdestruct", "high", "firm", t, s, f"{t.name}() reaches selfdestruct without authorisation")
        for m in t.of("mod_"):
            if m.known and not m.trusted and not re.search(r"[lL]ock|[pP]aus|When|Once|Initiali", m.name) and ROLE_NAME.match(m.name) and _ROLEISH.search(m.name) and not any(x.startswith(("role:", "object:", "maybe", "sig")) for x in a.at(t)) \
                    and not any(any(x.startswith(("x:", "u:")) for x in cond_tags(c.cond)) and a.gate(c) for c in t.of("check")):
                owner, mod = a.m.modifier(m.name.rpartition(".")[2])
                a.declared("ineffective-modifier", "high", "firm", owner, owner.unit.lex.match[mod.body_start], m.name,
                           f"modifier {m.name} does not revert for any caller; used by {t.name}()", function=t.label)


def _about(c, names: set) -> bool:
    """The check compares the written parameters, or the time, with state: open to everyone on a condition."""
    tags = cond_tags(c.cond)
    if c.cond[0] == "val":                                    # require(exists[id]) decides nothing, require(verifier.verify(x)) does
        return c.cond[1].call is not None and any(x.names("p:") & names for x in c.cond[1].call.args)
    stored = any(x.startswith(("s:", "x:")) for x in tags)
    return stored and ("time" in tags or any("p:" + n in tags for n in names) or any(
        k.names("p:") & names for v in cond_values(c.cond) for k in v.keys))


def _mint(a: Analysis, t: Trace) -> None:
    """Balance credited by a caller-chosen amount with nothing paid, burnt or checked."""
    for w in t.of("write"):
        if w.op != "+=" or not w.keys or not w.value.has("p:") or not any(user(k) for k in w.keys) or a.own(t, w) or a.pays_in(t):
            continue
        others = t.of("write")
        supply = any(o is not w and not o.keys and o.op == "+=" and o.value.names("p:") & w.value.names("p:") for o in others)
        debit = any(o.op in ("-=", "delete") or o.op == "=" and "sender" in {x for k in o.keys for x in k.tags} for o in others if o is not w and o.keys)
        spent = any(r.op == "-=" and overlap(r.id, w.id) for x in a.traces for r in x.of("write"))
        if supply and spent and not debit and not t.of("unknown") and not any(not c.view for c in t.of("call")):
            a.hit("missing-access-control", "high", "firm", t, w, f"{t.name}() credits {_var(w)} by a caller-chosen amount without payment or authorisation",
                  title="Anyone can mint", state=w.id)
            return


def _debit(a: Analysis, t: Trace) -> None:
    """Somebody else's balance reduced by a caller-chosen amount without allowance, role or payment."""
    # an NFT: the counter moves by one and the owner entry of a caller-chosen id changes
    nft = any(o.typ == "address" and o.op == "=" and o.keys and o.keys[0].has("p:") and o.value.has("p:") for o in t.of("write"))
    for w in t.of("write"):
        who = w.keys[0].names("p:") if w.keys else set()
        if w.op != "-=" and not (w.op == "=" and w.value.names("s:") == {w.id}) or not who or "sender" in w.keys[0].tags or not (w.value.has("p:") or nft):
            continue
        if any("sender" in k.tags for e in t.of("read", "write") for k in e.keys):
            continue                                       # allowance[from][msg.sender] - amount reverts by itself
        if a.own(t, w) or a.pays_in(t) or any(f[4] is not None and f[4].names("p:") & who for _, f in a.flows(t)) or any(
                not c.view for c in t.of("call") if c.cls != "callback") or "bal:this" in w.value.tags or not any(
                o.op == "+=" and overlap(o.id, w.id) for x in a.traces for o in x.of("write")):
            continue
        a.hit("arbitrary-from", "high", "firm", t, w, f"{t.name}() reduces {_var(w)} of parameter {_names(who)} without checking that the caller may spend it",
              title="Anyone can move or burn another user's balance", state=w.id)
        return


def _stale_pair(a: Analysis, t: Trace) -> None:
    """from and to balances cached before both writes: a transfer to oneself mints."""
    writes = [w for w in t.of("write") if (w.op == "=" or w.cached) and w.keys and not w.id.startswith("slot:") and "s:" + w.id in w.value.tags][:60]
    for n, x in enumerate(writes):
        for y in writes[n + 1:]:
            kx, ky = (w.keys[0].tags - {"const"} for w in (x, y))
            if x.id != y.id or kx == ky or not (user(x.keys[0]) and user(y.keys[0])) or not t.reaches(x, y):
                continue
            if any(r.kind == "read" and r.id == x.id and x.seq < r.seq < y.seq for r in t.events) or any(
                    l[0] == "cmp" and l[1] == "!=" and {l[2].tags, l[3].tags} == {x.keys[0].tags, y.keys[0].tags} for c in t.of("check") for l in leaves(c.cond)):
                continue
            a.hit("self-transfer", "high", "firm", t, y, f"both balances in {x.id} are read before either is written; with the same account on both sides the second write wins",
                  state=x.id)
            return


_CALLBACK = re.compile(r"executeOperation$|on(?:ERC3156)?FlashLoan\w*$|receiveFlashLoan$|uniswapV2Call$|pancakeCall$|\w+(?:Swap|Flash|Mint)Callback$|callFunction$|onMorpho\w+$")


def _d_callback(a: Analysis) -> None:
    for t in a.traces:
        _stale_pair(a, t)
        if not _CALLBACK.match(t.name) or a.own(t) or t.fn.visibility not in ("external", "public"):
            continue
        acts = [e for e in t.events if e.kind == "call" and not e.view or e.kind == "write"]
        checked = any(x[:2] == "p:" and re.search(r"initiator|sender|caller", x, re.I) for c in t.of("check") for x in cond_tags(c.cond)) or any(
            "sender" in cond_tags(c.cond) for c in t.of("check"))
        if acts and not checked and not any("sender" in v.tags for c in t.of("unknown") for v in c.args):
            a.hit("unprotected-callback", "medium", "firm", t, acts[0], f"{t.name}() acts ({acts[0].method + '()' if acts[0].kind == 'call' else 'writes ' + acts[0].id}) "
                  "without checking that msg.sender is the pool or lender, or who started the loan")


def _payout(a: Analysis, t: Trace) -> None:
    session = any(re.search(r"unlocked", m.name, re.I) for m in t.of("mod_"))        # flash accounting: debts are settled before the unlock ends
    for e, (way, kind, token, src, to, amount) in a.flows(t):
        if src is not None and any(c.seq < e.seq and not c.view and meets(c.target.names("p:"), src.names("p:")) for c in t.of("call")):
            continue                                       # flash loan: the source was just called and agreed
        if way == "move" and kind != "nft" and src.has("p:") and "sender" not in src.tags and not a.own(t, e):
            permit = [c for c in t.of("call") if c.method == "permit" and c.seq < e.seq]
            a.hit("arbitrary-from", "medium" if permit else "high", "tentative" if permit else "firm", t, e,
                  f"{t.name}() moves tokens from parameter {_names(src.names('p:'))}: anyone who approved this contract can be drained"
                  + (" (the permit() before it does not help for tokens whose fallback accepts any call)" if permit else ""))
        if way == "in" and kind != "nft" and src.has("p:") and "sender" not in src.tags and not a.own(t, e):
            credited = [w for w in t.of("write") if w.op in ("+=", "=") and w.keys]
            same = any(k.names("p:") & src.names("p:") for w in credited for k in w.keys)
            if not same and (credited or t.of("call")[-1] is e):
                a.hit("arbitrary-from", "high", "firm", t, e, f"{t.name}() pulls tokens from parameter {_names(src.names('p:'))}" + (
                    " and credits somebody else" if credited else ": anyone who approved this contract can be charged"))
        if way != "out" or not user(to) or a.own(t, e) or a.source(to, t, e) != "user":
            continue
        ledger = any("sender" in k.tags for x in t.of("read", "write") for k in x.keys) or any(
            "sender" in v.tags for c in t.of("check") for v in cond_values(c.cond))
        given = any("sender" in v.tags for c in t.of("call", "unknown") if c is not e and not (c.kind == "call" and a.flow(c) and a.flow(c)[0] == "out")
                    for v in c.args)
        free = amount.has("p:") or "bal:this" in amount.tags
        repaid = any(c.seq > e.seq and "bal:this" in cond_tags(c.cond) for c in t.of("check"))      # flash loan or swap callback
        if e.cls == "low" and e.args and e.args[0].has("p:") and "enc" not in e.args[0].tags:
            continue                                       # arbitrary-call says more
        if free and not session and not repaid and not ledger and not given and not a.pays_in(t) and t.fn.kind == "function":
            debits = [w for w in t.of("write") if w.op == "-=" and w.keys]
            if any(meets(k.names("p:"), to.names("p:")) for w in debits for k in w.keys):
                continue                                   # claimFor(user): the owner of the balance is paid
            debit = bool(debits) and not any(k.has("p:") for w in debits for k in w.keys)
            if any(w.op in ("-=", "=") and w.keys and "this" in w.keys[0].tags for w in t.of("write")):
                continue                                   # tokens were pushed in before the call (pair-style burn)
            helper = bool(re.match(r"(?:sweepToken|refund(?:ETH|Native|Dust)|unwrapWETH|pull$|skim)", t.name)) or (
                t.fn.mutability == "payable" and kind == "eth" and not amount.has("p:"))
            router = not a.writers and all(v.mutability in ("constant", "immutable") for v, _ in a.m.vars.values())
            a.hit("unprotected-withdrawal", "low" if helper else "high" if not debit and not router else "medium", "tentative" if helper or debit or router else "firm", t, e,
                  f"{t.name}() sends {'ether' if kind == 'eth' else 'tokens'} of the contract to a caller-chosen address; " + (
                      f"it debits {_var(debits[0])} of a parameter without asking whether the caller may" if debits and not debit else "nothing ties the amount to the caller")
                  + (" (periphery-style helper: fine if the contract never holds funds between transactions)" if helper else ""))


# ── upgradeable contracts ────────────────────────────────────────────────────

def _upgradeable(a: Analysis) -> bool:
    names = [c.name for c in a.c.linear] + [b for c in a.c.linear for b in c.missing]
    return any(re.search(r"Upgradeable$|^Initializable$|^UUPS", n.rpartition(".")[2]) for n in names) or any(
        "once:initializer" in labs for t in a.traces for _, labs in a.labels(t))


def named_init(name: str) -> bool:
    return bool(re.match(r"_{0,2}(?:initiali[sz]e|init(?:[_A-Z]|$)|\w+_init(?:_unchained)?$|setUp$|setup$)", name))


def _d_upgrade(a: Analysis) -> None:
    for t in a.traces:
        named = named_init(t.name)
        writes = [w for w in t.of("write") if not w.keys and not w.id.startswith("slot:") and user(w.value)]
        if named and writes and not a.own(t):
            w = writes[0]
            a.hit("unprotected-initializer", "high", "firm", t, w, f"{t.name}() writes {_names(x.id for x in writes)} and can be called again by anyone: "
                  "no initializer modifier, no flag that is checked and set")
        for w in t.of("write"):
            if re.match(r"slot:\w*(?:IMPL|BEACON|ADMIN|impl)", w.id) and user(w.value) and not a.own(t, w):
                a.hit("unprotected-upgrade", "high", "firm", t, w, f"{t.name}() lets any caller replace the implementation or admin slot")
                break
    found = next(a.m.functions("_authorizeUpgrade", a.c.linear), None)
    if found:
        t = a.m.trace(found[0], found[1][0])
        if not a.own(t):
            c, f = found[0], found[1][0]
            a.declared("unprotected-upgrade", "high", "firm", c, f.header_start, "_authorizeUpgrade",
                       "_authorizeUpgrade does not check the caller, so anyone can upgrade the proxy")
    opened = next((t for t in a.traces if named_init(t.name) and any("once:" + x in a.at(t) for x in a.m.vars)), None)
    if opened and not _upgradeable(a) and not a.ctors and any(t.of("selfdestruct") for t in a.traces):
        a.declared("implementation-not-locked", "medium", "tentative", opened.owner, opened.fn.header_start, opened.name,
                   f"no constructor: until somebody calls {opened.name}() anyone can become the owner and reach selfdestruct. Fatal when proxies or wallets delegate to this contract")
    if not _upgradeable(a):
        return
    inits = [t for t in a.traces if any("once:initializer" in labs for _, labs in a.labels(t))]
    if inits and a.c.kind == "contract":
        x = []
        for c in a.c.linear:
            for f in c.sol.functions:
                if f.kind == "constructor":
                    x += c.unit.lex.texts[f.header_start:f.body_end]
        flags = {x[5:] for t in inits for x in a.at(t) if x.startswith("once:")}
        if not {"_disableInitializers", "initializer"} & set(x) and not any(w.id in flags for c in a.ctors for w in c.of("write")):
            t = inits[0]
            a.declared("implementation-not-locked", "low", "firm", t.owner, t.fn.header_start, t.name,
                       f"{t.name}() is open on the implementation contract itself: no constructor calls _disableInitializers()")
    later = {w.id for t in inits for w in t.of("write")}              # set again by the initializer
    proxied = any("_disableInitializers" in c.unit.lex.texts[f.header_start:f.body_end] for c in a.c.linear for f in c.sol.functions if f.kind == "constructor")
    for c in a.c.linear:
        lost = []
        for v in c.sol.state_vars:
            if v.name in later:
                continue
            x = c.unit.lex.texts
            first = x[v.token + 2:v.token + 10]
            first = first[:first.index(";")] if ";" in first else first
            zero = "".join(first) in ("0", "false", '""', "address(0)", "address(0x0)", "bytes32(0)") or len(first) > 2 and first[-1] == c.unit.enums.get(first[-3])
            if v.has_initializer and not v.mutability and not zero:
                lost.append(v)
        if lost:
            a.declared("upgradeable-state-init", "medium", "firm", c, lost[0].token, lost[0].name,
                       f"{_names(v.name for v in lost)} get{'s' * (len(lost) == 1)} a value at construction; the proxy's storage keeps zero", state=[v.name for v in lost])
    for t in a.ctors:
        for w in t.of("write"):
            if w.id not in later and w.value.lit != 0 and not getattr(w, "immutable", False) and not w.id.startswith("slot:") and not any("once" in x for x in a.at(t)) and w.id in a.writers | a.m.vars:
                a.hit("upgradeable-state-init", "medium" if proxied else "low", "tentative", t, w, f"the constructor sets {_var(w)}; behind a proxy it stays unset", state=w.id)
                break
    # a base with variables, no gap and no namespace, followed by another contract's variables
    def slots(c):
        return [v for v in c.sol.state_vars if v.mutability not in ("constant", "immutable") and "gap" not in v.name.lower()]
    order = [c for c in reversed(a.c.linear)]
    for n, c in enumerate(order[:-1]):
        gap = any("gap" in v.name.lower() for v in c.sol.state_vars)
        after = [d.name for d in order[n + 1:] if slots(d)]
        gaps = sum(any("gap" in v.name.lower() for v in d.sol.state_vars) for d in order)
        if slots(c) and not gap and after and gaps:
            a.declared("storage-layout", "low" if gaps > 1 else "info", "tentative", c, slots(c)[-1].token, slots(c)[-1].name,
                       f"{c.name} has state and no __gap while other bases have one; a new variable here shifts {_names(after)}")


def _d_shadow(a: Analysis) -> None:
    for sid, (v, c) in a.m.vars.items():
        if "@" in sid and v.mutability not in ("constant", "immutable") and "gap" not in v.name:
            owners = [o.name for s, (x, o) in a.m.vars.items() if x.name == v.name]
            if c.name == owners[0]:
                if all(x.visibility == "private" for s, (x, o) in a.m.vars.items() if x.name == v.name):
                    continue                              # the compiler keeps private variables apart
                used = any(w.id.startswith(v.name + "@") for t in a.traces for w in t.of("write"))
                a.declared("shadowed-state", "low" if used else "info", "firm", c, v.token, v.name,
                           f"{v.name} exists separately in {_names(owners)}; functions of each contract use their own copy")


def _d_flash(a: Analysis) -> None:
    """Flash loan repaid by a balance check while a deposit function can credit the same money."""
    for t in a.traces:
        lock = a.locks(t)
        for c in t.of("call"):
            if c.view or c.cls in ("send", "staticcall", "self") or not any(k.seq > c.seq and "bal:this" in cond_tags(k.cond) for k in t.of("check")):
                continue
            if a.source(c.target, t, c) != "user" or a.guarded(t, c) or not (a.flow(c) or any(e.seq < c.seq for e, _ in a.flows(t, "out"))):
                continue
            for d in a.traces:
                credit = [w for w in d.of("write") if w.op == "+=" and w.keys and any("sender" in k.tags for k in w.keys)]
                funded = a.flows(d, "in") or any("value" in w.value.tags for w in credit)
                if d is not t and credit and funded and not (lock and a.locks(d)) and not a.guarded(d):
                    a.hit("flash-loan-accounting", "high", "firm", t, c, f"{t.name}() accepts the loan as repaid when the balance is back, and {d.name}() called from inside "
                          f"{c.method}() restores the balance while crediting {_var(credit[0])} to the borrower", deposit=d.name)
                    return


# ── vaults, oracles, arithmetic ──────────────────────────────────────────────

def _d_vault(a: Analysis) -> None:
    """``shares = amount * supply / balanceOf(this)`` and then a mint of those shares."""
    for t in a.traces:
        for d in t.of("div"):
            if "bal:this" not in d.den.tags or "plusc" in d.den.tags or d.up:
                continue
            tag = f"d:{d.seq}"
            minted = [w for w in t.of("write") if w.op == "+=" and tag in w.value.tags and w.keys]
            supply = {w.id for w in t.of("write") if w.op == "+=" and not w.keys and tag in w.value.tags}
            if not minted or a.guarded(t, d) or not any("s:" + s in d.num.tags or "s:" + s in d.den.tags and "div" in d.den.tags for s in supply):
                continue
            dead = any(w.op == "+=" and w.keys and all(k.tags <= {"const"} for k in w.keys) for x in (t, *a.ctors, *(
                i for i in a.traces if a.guarded(i))) for w in x.of("write"))
            if dead:
                continue
            checked = any(tag in v.tags and o.lit is not None for c in t.of("check") for l in leaves(c.cond) if l[0] == "cmp"
                          for v, o in ((l[2], l[3]), (l[3], l[2])))
            a.hit("vault-inflation", "medium" if checked else "high", "firm", t, d,
                  f"{t.name}() prices shares with the live token balance (line {d.line}) and has neither virtual shares nor dead shares: the first depositor "
                  "can donate tokens so that the next deposit " + ("loses value to rounding" if checked else "mints zero shares"), zero_share_check=checked)
            break


def _d_spot(a: Analysis) -> None:
    for t in (*a.traces, *a.views):
        spot = {x for e in t.events if e.kind in ("write", "call", "check", "return") for x in _carried(e) if x.startswith("spot:") and x != "spot:quote"}
        if not spot or any(re.search(r"umulative|observe|consult", e.method) for e in t.of("call")) or any(
                "twap" in x for e in t.of("write", "check", "return", "call") for x in _carried(e)):
            continue
        trades = any(re.search(r"^swap|^mint$", c.method) for c in t.of("call"))
        if any(any(x[:2] == "p:" and re.search(r"min|max|limit|slip|desired", x, re.I) or x == "value" and trades and cond_tags(c.cond) & spot for x in cond_tags(c.cond))
               for c in t.of("check")):
            continue                                      # a trade: the caller bounds the result
        for e in t.events:
            flow = a.flow(e)
            values = [flow[5]] if flow and flow[0] in ("out", "mint") else [e.value] if e.kind == "write" or e.kind == "return" and not e.frame.depth else \
                cond_values(e.cond) if e.kind == "check" else e.args if e.kind == "call" and re.search(r"borrow|liquidate", e.method, re.I) else []
            bad = next((v for v in values if v is not None and any(x in v.tags for x in spot) and v.tags & {"div", "ceil", "masked"}), None)
            if bad is None or e.kind == "check" and not any(x == "value" or x.startswith("s:") for x in cond_tags(e.cond)):
                continue
            if e.kind == "return" and (t.mutating or not re.search(r"price|value|worth|rate|collateral|tvl|quote", t.name, re.I)):
                continue
            what = _names(x[5:].replace("ratio", "balanceOf ratio") for x in bad.tags if x.startswith("spot:"))
            a.hit("spot-price", "high" if t.mutating and not a.guarded(t) else "medium", "firm", t, e,
                  f"a value computed from {what} reaches {'a ' + e.kind if e.kind != 'call' else e.method + '()'}; a flash loan can move it within one transaction")
            break


def _d_lp(a: Analysis) -> None:
    """LP token priced from a pool that is mid-withdrawal in its own callback (Curve, Balancer)."""
    for t in (*a.traces, *a.views):
        probe = any(re.search(r"admin_fees|ensureNotIn|remove_liquidity|manageUserBalance|reentrancy", c.method, re.I) for c in t.of("call", "unknown")
                    if c.kind == "call") or any(re.search(r"ensureNotIn|reentrancy", c.name, re.I) for c in t.of("unknown"))
        for c in t.of("call"):
            if c.method in ("get_virtual_price", "getPoolTokens") and not probe and any(
                    "lp:" + c.method in x for e in t.of("write", "return", "check", "call") if e.seq > c.seq for x in [_carried(e)]):
                a.hit("read-only-reentrancy", "medium", "tentative", t, c, f"{c.method}() can be read while the pool is inside a withdrawal callback (pools with ether or hook "
                      "tokens); nothing here triggers the pool's reentrancy lock first", title="LP price read without the pool's reentrancy check")
                break


def _carried(e) -> set:
    vs = cond_values(e.cond) if e.kind == "check" else [e.value] if e.kind != "call" else [*e.args, e.value]
    return set().union(*(v.tags for v in vs if v is not None))


_L2 = re.compile(r"arbitrum|optimism|\bL2\b|layer ?2|zksync|scroll|linea\b|sequencer", re.I)


def _d_oracle(a: Analysis) -> None:
    for t in (*a.traces, *a.views):
        for c in t.of("call"):
            if c.method == "latestAnswer" and c.view:
                a.hit("oracle-validation", "medium", "firm", t, c, "latestAnswer() gives no timestamp, so a stale price cannot be detected")
            if c.method != "latestRoundData" or c.ignored or c.cls == "self":
                continue
            tag = f"cl{c.seq}:"
            seen: set = set()
            used = False
            for e in t.events:
                if e.seq <= c.seq:
                    continue
                if e.kind == "check":
                    seen |= {x[len(tag):] for x in cond_tags(e.cond) if x.startswith(tag)}
                elif e.kind in ("unknown", "call"):
                    seen |= {x[len(tag):] for v in e.args for x in v.tags if x.startswith(tag) and x[len(tag):] != "answer"}
                elif e.kind == "return" and e.value is not None and e.frame.depth == 0:
                    seen |= {x[len(tag):] for x in e.value.tags if x.startswith(tag) and x[len(tag):] in ("updatedAt", "startedAt")}
                if e.kind in ("return", "write", "div", "muldiv", "cast"):
                    used = True
            seen |= {x[len(tag):] for cond in t.conds.values() for x in cond_tags(cond) if x.startswith(tag)}
            if t.returned is not None:                        # handed on to the caller, also through min()
                seen |= {x[len(tag):] for x in t.returned.tags if x.startswith(tag) and x[len(tag):] in ("updatedAt", "startedAt")}
            if "startedAt" in seen or not used or re.search(r"sequencer|uptime", c.target.ref or "", re.I):
                continue                                  # a sequencer feed, or a wrapper that returns the round
            if "updatedAt" not in seen:
                a.hit("oracle-validation", "medium", "firm", t, c, "the answer of latestRoundData() is used and updatedAt is never compared with the time"
                      + ("" if "answer" in seen else "; answer > 0 is not checked either"), title="Chainlink price is used without a staleness check")
            elif "answer" not in seen:
                a.hit("oracle-validation", "low", "firm", t, c, "a zero or negative answer is accepted", title="Chainlink answer is not checked to be positive")
            hint = any(_L2.search(u.lex.text) for u in (o.unit for o in a.c.linear) if not u.vendor)
            sequencer = any("startedAt" in x for e in t.of("check") for x in cond_tags(e.cond))
            if not sequencer and "updatedAt" in seen:
                a.hit("oracle-validation", "low" if hint else "info", "tentative", t, c, "no L2 sequencer uptime check in this path (relevant on rollups only)",
                      title="L2 sequencer status is not checked")


def _d_arithmetic(a: Analysis) -> None:
    for t in (*a.traces, *a.views):
        for e in t.of("muldiv"):
            left, right = operands(e.node)
            first, other = (e.l, right) if "div" in e.l.tags else (e.r, left)
            d = next((x for x in t.of("div") if f"d:{x.seq}" in first.tags and x.seq < e.seq), None)
            if d is None or d.frame is not e.frame and d.frame.caller is not e.frame or "scaled" in d.num.tags | first.tags | d.den.tags or d.num.lit is not None \
                    or d.num.has("max:") or (d.den.lit or 0) >= 10 ** 6:
                continue                                  # fixed-point code scales the numerator first
            if text_of(other) == text_of(operands(d.node)[1]):
                continue                                  # x / unit * unit floors on purpose
            top = operands(d.node)[0]
            if d.den.lit == 2 or d.node.k == "call" and len(d.node.args) > 1 and not re.match("div", getattr(d.node.f, "name", "")) or top is not None and (
                    getattr(top, "op", "") == "*" or top.k == "call" and getattr(top.f, "name", "") == "mul"):
                continue                                  # a * b / c * d loses one unit, a / b * c can lose everything
            if "time" in first.tags or d.den.has("max:") or d.num.has("len:"):
                continue
            a.hit("divide-before-multiply", "low", "firm", t, e, f"{clip(text_of(d.node), 80)} is rounded down and then multiplied (line {e.line})", divide_line=d.line)
    _rounding(a)
    _downcast(a)


def _rounding(a: Analysis) -> None:
    """Exact amount out against a rounded-down debit, or an exact credit against a rounded-down payment."""
    for t in a.traces:
        divs = {f"d:{d.seq}": d for d in t.of("div") if not d.up}

        def floored(v: V, exact: set):
            if "ceil" in v.tags or "div" not in v.tags:
                return None
            return next((d for k, d in divs.items() if k in v.tags and not ("scaled" in d.den.tags and "scaled" in d.num.tags) and d.num.names("p:") & exact and not d.num.tags & {"bal:other"}), None)

        for e, (way, kind, token, src, to, amount) in a.flows(t):
            exact = amount.names("p:") if not amount.tags & {"div", "ceil"} else set()
            if way == "out" and exact:
                for w in t.of("write"):
                    d = floored(w.value, exact) if w.op == "-=" and w.keys else None
                    if d:
                        a.hit("rounding-direction", *_grade(d), t, d, f"{t.name}() pays out exactly {_names(exact)} but debits {_var(w)} by a value rounded down; "
                              "small amounts can cost nothing")
                        break
            elif way == "in" and "div" in amount.tags:
                for w in t.of("write"):
                    want = w.value.names("p:") if w.op == "+=" and w.keys and not w.value.tags & {"div", "ceil"} else set()
                    d = floored(amount, want) if want else None
                    if d:
                        a.hit("rounding-direction", *_grade(d), t, d, f"{t.name}() credits exactly {_names(want)} to {_var(w)} but collects an amount rounded down")
                        break


def _grade(d) -> tuple:
    """Helpers such as rayDiv round to nearest: a hint only."""
    nearest = d.node.k == "call" and re.search(r"(?:ray|wad|percent)(?:Mul|Div)$|^[rw](?:mul|div)$", text_of(d.node.f))
    return ("low", "tentative") if nearest else ("medium", "firm")


def _downcast(a: Analysis) -> None:
    for t in a.traces:
        if a.guarded(t):
            continue
        for e in t.of("cast"):
            to, frm = _bits(e.to), _bits(e.v.typ)
            if not to or frm <= to or e.to[0] != e.v.typ[0] or not e.v.has("p:") or e.v.tags & {"masked", "mod", "time", "block", "hash"}:
                continue
            names = e.v.names("p:")
            limits = (2 ** to, 2 ** to - 1)
            bounded = any(any(v.names("p:") & names for v in cond_values(c)) and ("max:" + e.to in cond_tags(c) or any(v.lit in limits for v in cond_values(c)))
                          for c in (k.cond for k in t.of("check"))) or any(
                any(v.names("p:") & names for v in cond_values(t.conds[arm])) for arm in e.path if arm in t.conds)
            compared = any(l[0] == "cmp" and any(v.names("p:") & names for v in l[2:4]) and not any(v.lit == 0 for v in l[2:4])
                           for c in t.of("check") for l in leaves(c.cond))
            if bounded or e.v.has("max:"):
                continue
            tag = f"k:{e.seq}"
            stored = [w for w in t.of("write") if tag in w.value.tags and "masked" not in w.value.tags]
            if not stored:
                continue
            full = [x for x, f in a.flows(t) if f[5].names("p:") & names and tag not in f[5].tags] or \
                [w for w in t.of("write") if w.value.names("p:") & names and tag not in w.value.tags]
            a.hit("unsafe-downcast", "info" if compared else "medium" if full else "low", "firm" if not compared else "tentative", t, e,
                  f"{_names(names)} ({e.v.typ}) is cut to {e.to} and stored in {_var(stored[0])}" + (" while the full value is used elsewhere" if full else ""))


# ── signatures ───────────────────────────────────────────────────────────────

def _d_signatures(a: Analysis) -> None:
    """Looks at what the signed digest contains and what the function marks as used.

    Left out: view helpers, digests built by code that is not available, and digests that hold
    a nonce which the function also consumes.
    """
    for t in a.traces:
        for r in t.of("recover"):
            tags = r.digest.tags
            checks = t.of("check")
            writes = [w for w in t.of("write")]
            hidden = any(x.startswith(("u:", "x:")) for x in tags)
            if any(l[0] == "cmp" and l[1] == "==" and any(v.names("p:") & r.digest.names("p:") and re.search(r"nonce|sequence", " ".join(o.names("x:")), re.I)
                                                          for v, o in ((l[2], l[3]), (l[3], l[2]))) for c in checks for l in leaves(c.cond)):
                continue                                         # the nonce lives in another contract
            if any(not c.view and re.search(r"permit|nonce", c.method, re.I) and any(meets(x.names("p:"), r.digest.names("p:")) for x in c.args) for c in t.of("call")):
                continue                                         # Permit2 or a nonce manager consumes the signed order
            effect = [w for w in writes if w.op in ("+=", "-=")] or a.flows(t, "out") or [c for c in t.of("call") if not c.view]
            for c in checks:                                     # require(order.reactor == address(this)) binds the digest as well
                for l in leaves(c.cond):
                    if l[0] == "cmp" and l[1] == "==":
                        for v, o in ((l[2], l[3]), (l[3], l[2])):
                            if meets(v.names("p:"), r.digest.names("p:")):
                                chain = o.ref and re.search(r"chain|domain|eid", o.ref + " ".join(v.names("p:")), re.I)
                                tags = tags | o.tags & {"this", "chainid"} | ({"chainid"} if chain else set())
            sig_names = set().union(set(), *(s.names("p:") for s in r.sig))

            def consumed(w) -> bool:
                if "s:" + w.id in tags:
                    return True
                looked = any(overlap(x[2:], w.id) for c in checks for x in cond_tags(c.cond) if x[:2] == "s:")
                return looked and bool(w.keys) and (w.value.lit != 0 or w.op == "delete")
            used = [w for w in writes if consumed(w)]
            role = a.guarded(t) or any(x.startswith("role:") for _, labs in a.labels(t) for x in labs)
            if not used and not hidden and not role \
                    and (writes or effect):
                outside = any(l[0] == "cmp" and any(v.names("p:") & r.digest.names("p:") and o.has("x:") for v, o in ((l[2], l[3]), (l[3], l[2])))
                              for c in checks for l in leaves(c.cond))         # a nonce kept by another contract
                a.hit("signature-replay", "high" if effect and not outside else "medium", "firm" if effect and not outside else "tentative", t, r,
                      f"{t.name}() accepts the same signature again: no nonce in the digest is consumed and no digest is marked as used",
                      digest=sorted(x for x in tags if x[:2] in ("p:", "s:") or x in ("chainid", "this", "domain")))
            elif used and r.raw and sig_names:
                by_sig = [w for w in used if any(k.names("p:") & sig_names and not (k.names("p:") - sig_names) for k in w.keys)]
                bounded = any(v.names("p:") & sig_names and any(o.lit not in (0, None) for o in cond_values(c.cond)) for c in checks for v in cond_values(c.cond))
                if by_sig and len(by_sig) == len(used) and not bounded:
                    a.hit("signature-malleability", "medium", "firm", t, by_sig[0],
                          f"{_var(by_sig[0])} is keyed by the signature; the mirrored signature (n - s) passes ecrecover again")
            if not hidden and not tags & {"domain"} and not r.digest.has("i:"):
                if "hash" not in tags and tags and all(x.startswith("p:") for x in tags):
                    if effect and not any(x.startswith("role") for x in a.at(t)):
                        a.hit("signature-replay", "medium", "tentative", t, r, f"the signed hash is parameter {_names(r.digest.names('p:'))} itself: the other arguments "
                              "are not bound to the signature", title="Signature does not cover the arguments")
                elif "this" not in tags or "chainid" not in tags:
                    lost = [n for n, x in (("the contract address", "this"), ("the chain id", "chainid")) if x not in tags]
                    a.hit("signature-replay", "medium" if len(lost) == 2 else "low", "firm", t, r, f"the digest holds neither a domain separator nor {' nor '.join(lost)}"
                          if len(lost) == 2 else f"the digest does not hold {lost[0]}", title="Signature is not bound to this deployment", where=t.label + ":domain")
            if r.raw:
                _zero(a, t, r, checks)


def _zero(a: Analysis, t: Trace, r, checks) -> None:
    against = []
    for c in checks:
        for l in leaves(c.cond):
            if l[0] == "cmp":
                for v, o in ((l[2], l[3]), (l[3], l[2])):
                    if "ecrec" in v.tags:
                        if o.lit == 0:
                            return
                        against.append(o)
                    elif o.lit == 0 and v.names("p:") and any(v.names("p:") & x.names("p:") for x in against):
                        return
            elif "ecrec" in l[1].tags or any("ecrec" in k.tags for k in l[1].keys):
                against.append(l[1])
    for o in against:                                     # require(owner != address(0)) earlier is just as good
        if any(l[0] == "cmp" and l[1] == "!=" and 0 in (l[2].lit, l[3].lit) and (l[2].names("p:") | l[3].names("p:")) & o.names("p:")
               for c in checks for l in leaves(c.cond)):
            return
    weak = [o for o in against if user(o) or o.keys]
    a.hit("ecrecover-zero", "medium" if weak else "low", "firm" if weak else "tentative", t, r,
          "an invalid signature recovers address(0), which " + ("can equal the expected signer chosen by the caller" if weak else "is not rejected"))


# ── external calls ───────────────────────────────────────────────────────────

_TOKEN = re.compile(r"^I?(?:ERC|EIP|BEP)?_?20|^I?Token(?:Interface)?$|^(?:Standard|Basic)Token$")


def _d_calls(a: Analysis) -> None:
    holds = any(any(not (x.cls == "low" and x.target.has("p:") and x.args) for x, _ in a.flows(t)) or any("bal:this" in cond_tags(c.cond) for c in t.of("check"))
                for t in a.traces)
    bare_code = not holds and not a.writers and all(v.mutability in ("constant", "immutable") for v, _ in a.m.vars.values())       # MultiSend and the like: meant to be delegatecalled
    weak: dict = {}                                        # one row per contract for the low ones
    for t in a.traces:
        returned = [e.value for e in t.of("return") if e.value is not None]
        for e in t.of("call"):
            labs = a.at(t, e)
            open_ = not any(x.startswith(("role:", "once:", "sig", "proof", "object:")) for x in labs)
            data = e.args[0] if e.args else V()
            if e.cls == "delegatecall" and open_ and e.target.tags != {"this"} and a.source(e.target, t, e) == "user":
                a.hit("arbitrary-delegatecall", *(("low", "tentative") if bare_code else ("high", "firm")), t, e, f"{t.name}() runs code at {_names(e.target.names('p:') or e.target.names('s:') or ['msg.sender'])} "
                      "with this contract's storage and balance")
            elif e.cls == "low" and open_ and e.target.has("p:") and not any(re.search("predict|compute", x) for x in e.target.names("u:")) and data.has("p:") and "enc" not in data.tags and a.source(e.target, t, e) == "user":
                bare = not holds and not a.writers or "maybe" in labs       # a multicall helper, or a check that was not understood
                if not holds and not a.m.vars:
                    continue                                         # Multicall3: no state, no funds, nobody approves it
                router = not a.writers and not any("bal:this" in cond_tags(c.cond) for x in a.traces for c in x.of("check"))    # a swap helper that keeps nothing
                a.hit("arbitrary-call", "low" if bare else "high" if holds and not router else "medium", "tentative" if bare or router else "firm", t, e,
                      f"{t.name}() calls parameter {_names(e.target.names('p:'))} with caller-supplied data"
                      + ("; token approvals given to this contract can be spent" if holds else ""))
            if getattr(e, "asm", False) or getattr(e, "safe", False) or e.cls in ("self", "callback"):
                continue
            if e.cls in ("low", "send", "delegatecall"):
                flag = getattr(e, "flag", None) if getattr(e, "tupled", False) else "" if e.ignored else "?"
                checked = flag and (any("x:ok" in cond_tags(c.cond) and any(v.call is e for v in cond_values(c.cond)) for c in t.of("check"))
                                    or any(v.call is e or "x:ok" in v.tags for v in (*returned, t.returned))
                                    or any("x:ok" in w.value.tags for w in t.of("write")) or any("x:ok" in v.tags for u in t.of("unknown", "emit", "asmuse") for v in u.args)
                                    or any("x:ok" in cond_tags(c) for c in t.conds.values()))
                if not checked and e.method != "transfer" and not getattr(e, "kept", False):
                    money = e.value is not None and e.value.lit != 0
                    a.hit("unchecked-return", "medium" if money else "low", "firm", t, e, f"the success flag of {e.method}() is not checked" +
                          (": the payment can fail silently" if money else ""))
            elif e.cls == "iface" and e.ignored and e.method in ("transfer", "transferFrom") and e.returns in (None, ["bool"]):
                real = a.p.find(e.ttype, e.frame.unit)
                if re.search(r"721|1155|777|NFT|WETH|Weth|Pair$", e.ttype) or real is not None and real.kind != "interface":
                    continue                             # no return value, or a known token that reverts
                flow = a.flow(e)
                if not flow:
                    continue
                credit = flow[0] in ("in", "move")
                if credit and open_ and _TOKEN.search(e.ttype):      # any token, not one known contract
                    a.hit("unchecked-return", "medium", "firm", t, e, f"{e.method}() on {e.ttype} can return false without reverting; the deposit would be credited for free")
                elif _TOKEN.search(e.ttype):                                 # a named protocol token is known to revert
                    weak.setdefault(e.unit.name, []).append((t, e))
        for e, (way, kind, token, src, to, amount) in a.flows(t, "in"):
            if kind != "token" or not amount.has("p:") or a.guarded(t, e):
                continue
            names = amount.names("p:")
            credit = next((w for w in t.of("write") if w.op == "+=" and w.value.names("p:") & names and "bal:this" not in w.value.tags), None)
            if credit is None:
                continue
            src_ = a.source(token, t, e)
            many = token.has("p:") or token.ref and token.keys
            sev = ("medium", "tentative") if src_ == "user" and many else ("low", "tentative") if many else ("info", "tentative")
            a.hit("fee-on-transfer", *sev, t, e, f"{_var(credit)} grows by the requested {_names(names)}, not by the balance difference; a fee-on-transfer or rebasing "
                  "token leaves the contract short")


    for rows in weak.values():
        t, e = rows[0]
        more = ", ".join(str(n) for n in sorted({x.line for _, x in rows[1:]} - {e.line})[:12])
        a.hit("unchecked-return", "low", "firm", t, e, f"{e.method}() on {e.ttype} can return false without reverting" + (f"; also at lines {more}" if more else ""))


_DEX = re.compile(r"swap|exactInput|exactOutput|(?:add|remove)_?liquidity|exchange(?:_underlying)?$|joinPool|exitPool|unoswap|(?:in|de)creaseLiquidity", re.I)
_MIN = re.compile(r"min|limit(?!X)", re.I)
_MIN_AT = {"swapExactTokensForTokens": (1,), "swapExactETHForTokens": (0,), "swapExactTokensForETH": (1,), "addLiquidity": (4, 5), "addLiquidityETH": (2, 3),
           "removeLiquidity": (3, 4), "removeLiquidityETH": (2, 3), "exchange": (3,), "exchange_underlying": (3,), "add_liquidity": (1,),
           "remove_liquidity_one_coin": (2,), "remove_liquidity": (1,)}


def _d_trades(a: Analysis) -> None:
    for t in a.traces:
        for e in t.of("call"):
            if e.cls != "iface" or e.view or not _DEX.search(e.method):
                continue
            params = getattr(e, "params", []) or []
            named = [(p, v) for p, v in zip(params, e.args) if p]
            for v in e.args:
                named += list((v.fields or {}).items())
            mins = [(p, v) for p, v in named if isinstance(v, V) and _MIN.search(p) and not re.search(r"sqrt|tick", p, re.I)]
            base = e.method.replace("SupportingFeeOnTransferTokens", "")
            if not mins:
                mins = [("minimum output", e.args[i]) for i in _MIN_AT.get(base, ()) if i < len(e.args)]
            later = any(e.seq < c.seq and any(x[:2] == "p:" and re.search(r"min|out|expected|slip", x, re.I) for x in cond_tags(c.cond))
                        or cond_tags(c.cond) & {"twap", "cl:answer"} for c in t.of("check"))
            admin = a.guarded(t, e)
            sev = ("low", "tentative") if admin else ("medium", "firm")
            if mins and not later:
                if all(v.lit in (0, 1) and not v.has("p:") for _, v in mins):
                    a.hit("missing-slippage", *sev, t, e, f"{e.method}() is called with {mins[0][0]} = {mins[0][1].lit}: a sandwich can take the whole difference")
                elif all(any(x.startswith("spot:") for x in v.tags) and not any(x[:2] == "p:" and _MIN.search(x) for x in v.tags) for _, v in mins):
                    a.hit("missing-slippage", *sev, t, e, f"{mins[0][0]} of {e.method}() is quoted from the same pool in the same transaction, so it follows the manipulated price",
                          title="Minimum output is computed on-chain from the pool")
            dead = next((v for p, v in named if isinstance(v, V) and re.search(r"deadline|expir", p, re.I)), None)
            if dead is None and base in _MIN_AT and base[0] in "sar" and "_" not in base and "xchange" not in base and e.args:
                dead = e.args[-1]
            if dead is not None and ("time" in dead.tags and not user(dead) or dead.has("max:")):
                a.hit("missing-deadline", "low", "firm", t, e, f"the deadline of {e.method}() is computed at execution time, so a held-back transaction never expires")


def _d_value(a: Analysis) -> None:
    """msg.value read inside a loop, and payable multicalls that reuse one payment."""
    credits = [t for t in a.traces if t.fn.mutability == "payable" and any("value" in w.value.tags for w in t.of("write"))]
    for t in a.traces:
        if t.fn.mutability != "payable":
            continue
        for e in t.of("msgvalue"):
            if not e.loops:
                continue
            outer = next((x.frame for x in t.of("loop") if x.id == e.loops[-1]), None)
            spent = [x for x in t.of("check") if x.seq > e.seq and x.loops == e.loops and x.frame is e.frame and x.frame is not outer
                     and "value" in cond_tags(x.cond)]                # a helper cannot know the running total
            spent += [x for x in t.of("check") if x.seq > e.seq and x.loops == e.loops and any(
                l[0] == "cmp" and any("value" in v.tags and (o.ref and not o.has("p:") or o.lit) for v, o in ((l[2], l[3]), (l[3], l[2]))) for l in leaves(x.cond))]
            spent += [x for x in t.events if x.seq > e.seq and x.loops[:len(e.loops)] == e.loops and x.kind in ("call", "write")
                     and x.value is not None and "value" in x.value.tags and "div" not in x.value.tags and (x.kind == "call" or x.op == "+=")]
            if spent:
                a.hit("msg-value-reuse", "high", "firm", t, e, "msg.value is read in every iteration, but it was paid once; it is "
                      f"{dict(call='sent', write='credited').get(spent[0].kind, 'accepted as full payment')} at line {spent[0].line}")
                break
        for e in t.of("call"):
            if e.cls == "delegatecall" and e.target.tags == {"this"} and e.loops and credits:
                a.hit("msg-value-reuse", "high", "firm", t, e, f"each delegatecall in this loop sees the same msg.value, and {_names(c.name for c in credits)} credits it",
                      title="Payable multicall reuses msg.value")


def _d_loops(a: Analysis) -> None:
    told: set = set()                                     # one row per array
    for t in a.traces:
        for w in t.of("write"):
            if w.op not in ("=", "delete") or w.keys or not w.typ.endswith("]") or w.value.tags - {"const"} or a.guarded(t, w):
                continue
            grow = [g.name for g, x in a.writers.get(w.id, ()) if x.op == "push" and not any(y.id == w.id and y.op in ("=", "delete") and g.reaches(y, x) for y in g.of("write")) and not x.keys and not a.guarded(g, x)
                    and not any("len:" + w.id in cond_tags(c.cond) for c in g.of("check"))]
            if grow:
                a.hit("unbounded-loop", "medium", "firm", t, w, f"{t.name}() clears all of {w.id} at once, which {_names(grow)} lets anyone extend: freeing the slots can exceed "
                      "the block gas limit", title="Clearing an array that anyone can grow", state=w.id)
                break
        for e in t.of("loop"):
            c = e.bound.cond
            if not c or c[0] != "cmp" or e.bound.has("p:"):
                continue                                  # no bound, or the caller picks the page
            arrays = (c[2] if c[1] in (">", ">=") else c[3]).names("len:")
            for sid in arrays:
                grow = [(g, w) for g, w in a.writers.get(sid, ()) if w.op == "push" and not a.guarded(g, w)]
                shrinks = [(g, w) for g, w in a.writers.get(sid, ()) if w.op in ("pop", "delete")]
                if shrinks and {g.name for g, _ in grow} <= {t.name}:
                    continue                              # a queue that the same function works off
                grow = [(g, w) for g, w in grow if not any(x is g for x, _ in shrinks) and not any("len:" + sid in cond_tags(c.cond) or w.loops and any(
                    l[0] == "cmp" and any(x.has("len:") and y.tags and y.tags <= {"const"} and y.lit != 0 for x, y in ((l[2], l[3]), (l[3], l[2]))) for l in leaves(c.cond))
                    for c in g.of("check"))
                        and not (w.keys and all("sender" in k.tags for k in w.keys if k is not w.keys[-1] or len(w.keys) == 1))]
                work = [x for x in t.events if e.id in x.loops and (x.kind == "call" and not x.view or x.kind == "write")]
                if grow and work and sid not in told:
                    told.add(sid)
                    a.hit("unbounded-loop", "medium", "firm" if any(x.kind == "call" for x in work) else "tentative", t, e,
                          f"{t.name}() walks all of {sid}, which {_names(g.name for g, _ in grow)} lets anyone extend: it can exceed the block gas limit", state=sid)
                    break


def _d_misc(a: Analysis) -> None:
    for t in a.traces:
        for e in t.of("check"):
            tags = cond_tags(e.cond)
            if "origin" in tags:
                if any(l[0] == "cmp" and "origin" in l[2].tags | l[3].tags and "sender" not in l[2].tags | l[3].tags and 0 not in (l[2].lit, l[3].lit)
                       for l in leaves(e.cond)):
                    a.hit("tx-origin", "medium", "firm", t, e, "the check passes for any contract the privileged account is lured into calling")
        for c in (*(c.cond for c in t.of("check")), *t.conds.values()):
            for l in leaves(c):
                if l[0] == "cmp" and l[1] in ("==", "!=") and any("hash" in v.tags and v.tags & {"time", "block"} and not v.has("p:") and o.has("p:") and "hash" not in o.tags
                                                                  for v, o in ((l[2], l[3]), (l[3], l[2]))):
                    e = next((x for x in t.events if x.kind == "check" and x.cond is c), None) or t.events[0]
                    a.hit("weak-randomness", "medium", "firm", t, e, f"{t.name}() compares the caller's guess with hashed block values that a contract can compute itself")
        paid = [e for e, _ in a.flows(t, "out")]
        for c in (*(k.cond for k in t.of("check")), *(c for k, c in t.conds.items() if any(k in x.path for x in paid))) if paid else ():
            if any(l[0] == "cmp" and l[1] in ("==", "!=") and any("entropy" in v.tags and "hash" not in v.tags and o.has("s:")
                                                                  for v, o in ((l[2], l[3]), (l[3], l[2]))) for l in leaves(c)):
                a.hit("weak-randomness", "medium", "tentative", t, next((k for k in t.of("check") if k.cond is c), paid[0]), f"{t.name}() pays when a stored guess equals a "
                      "block hash; blockhash() returns zero for blocks older than 256, so the winner only has to wait")
                break
        for e in t.of("mod"):
            found = None
            if not e.l.has("p:") and e.l.tags & {"block", "time"} and "hash" not in e.l.tags:
                wins = [c for k, c in t.conds.items() if any(k in x.path for x in paid) for l in leaves(c) if l[0] == "cmp" and l[1] == "=="
                        and any("mod" in v.tags and v.tags & {"block", "time"} for v in l[2:4])]
                found = ("firm", f"{t.name}() pays when a block value has the right remainder; a contract can test that first and a proposer can choose it") \
                    if wins else ("firm", "the result of % comes from a block hash, difficulty or proposer, which a contract can read before it calls") \
                    if "entropy" in e.l.tags else None
            if found:
                a.hit("weak-randomness", "medium", found[0], t, e, found[1])
                break
        for e in t.of("mod"):
            if "hash" in e.l.tags and e.l.tags & {"time", "block"} and not e.l.has("x:"):
                a.hit("weak-randomness", "medium", "firm", t, e, "the result of % comes from hashed block values, which a contract can compute before it calls "
                      "and a block proposer can influence")
                break


_MONOTONE = re.compile(r"nonce|count|cumulative|lifetime|ever|last|time|index|epoch|round|id$|ids$|volume|history|total(?:Received|Deposited|Collected|Paid)", re.I)


def _d_secret(a: Analysis) -> None:
    """Number drawn from block values, stored, and later compared with what a caller sends."""
    asked = {s: t for t in a.traces for c in (*(k.cond for k in t.of("check")), *t.conds.values()) for l in leaves(c) if l[0] == "cmp" and l[1] in ("==", "!=")
             for v, o in ((l[2], l[3]), (l[3], l[2])) if o.has("p:") and not v.has("p:") for s in v.names("s:")}
    for t in (*a.ctors, *a.traces):
        for w in t.of("write"):
            if w.id in asked and "hash" in w.value.tags and "entropy" in w.value.tags and not w.value.has("p:"):
                a.hit("weak-randomness", "medium", "firm", t, w, f"{w.id} is drawn from public block values and {asked[w.id].name}() compares it with the caller's guess; "
                      "anyone can recompute or read it")
                return


def _d_wrap(a: Analysis) -> None:
    """Arithmetic that wraps (Solidity before 0.8, or ``unchecked``) on a caller-chosen number that nothing bounds.

    A bound is a comparison with something that is not zero, a checked operation on the same number, a token transfer of it,
    or the usual test of the result. Left out: owner functions, msg.value, numbers of 128 bits or less, and results that are not
    stored, paid out or checked.
    """
    done: set = set()
    for t in a.traces:
        sums = t.of("arith")
        for e in sums:
            tag = f"a:{e.seq}"
            if not e.wraps or not e.unit.wraps and e.frame.fn.mutability == "pure" or (e.tok, e.unit.name) in done or a.guarded(t, e) or e.l.typ.startswith("int") or e.r.typ.startswith("int"):
                continue
            risky = [(v, o) for v, o in (((e.r, e.l),) if e.op == "-" else ((e.l, e.r), (e.r, e.l))) if v.has("p:") and v.lit is None
                     and not v.has("len:") and not v.tags & {"mod", "masked", "div", "hash"} and not 0 < _bits(v.typ) <= 128]
            loose = [v for v, o in risky if not _bounded(a, t, e, tag, v, o, sums)]
            if not loose:
                continue
            stored = [w for w in t.of("write") if w.value is not None and tag in w.value.tags and "proof" not in w.value.tags]
            paid = [x for x, f in a.flows(t) if tag in f[5].tags]
            tested = [c for c in t.of("check") if tag in cond_tags(c.cond)]
            names = set().union(*(v.names("p:") for v in loose))
            raw = [w for w in t.of("write") if w.value is not None and w.value.names("p:") & names and tag not in w.value.tags] or \
                [x for x, f in a.flows(t) if f[5].names("p:") & names and tag not in f[5].tags]
            if e.op == "-":
                high = bool(paid) or any("s:" + w.id in e.l.tags for w in stored)
            else:
                high = e.op == "*" and bool(raw) and bool(paid or tested or stored)
            if not (stored or paid or tested and high):
                continue
            done.add((e.tok, e.unit.name))
            new = not e.unit.wraps                                   # an unchecked block: somebody thought about it
            late = e.op == "+" and (e.l.tags | e.r.tags) & {"time", "block"}
            sev = "low" if late else "medium" if new or not high else "high"
            a.hit("integer-overflow", sev, "tentative" if new or late or e.op == "*" and not high else "firm", t, e,
                  f"{clip(e.text, 80)} can {'go below zero' if e.op == '-' else 'exceed the type'}: {_names(names)} is chosen by the caller and not bounded; the result is "
                  + (f"stored in {_var(stored[0])}" if stored else "paid out" if paid else "used in a check") + (" (unchecked block)" if new else ""),
                  used_raw=sorted({x.line for x in raw})[:5])


def _bounded(a: Analysis, t: Trace, e, tag: str, v: V, o: V, sums: list) -> bool:
    names = v.names("p:")
    alike = o.tags - {"const"}
    for c in t.conds.values():                                       # if (v > limit) v = limit;
        for l in leaves(c):
            if l[0] == "cmp" and l[1] not in ("==", "!=") and any(x.names("p:") & names and y.tags & alike - names and not y.lit == 0 and tag not in x.tags | y.tags
                                                                  for x, y in ((l[2], l[3]), (l[3], l[2]))):
                return True
    for c in (*(c.cond for c in t.of("check")), *(t.conds[arm] for arm in e.path if arm in t.conds)):
        for l in leaves(c):
            if l[0] == "val":
                if l[2] and l[1].names("p:") & names and (l[1].call is not None or l[1].has("u:")) and tag not in l[1].tags:
                    return True                                      # a helper decides
                continue
            op, x, y = l[1:]
            if op in ("==", "!="):
                if op == "==" and any("div" in s.tags and tag in s.tags for s in (x, y)):
                    return True                                      # c / a == b
                if op == "==" and any(s.names("p:") & names and not (s.tags | q.tags) & {tag} and not q.has("p:") and not s.ref for s, q in ((x, y), (y, x))):
                    return True
                continue
            small, big = (x, y) if op[0] == "<" else (y, x)
            if small.names("p:") & names and not small.ref and tag not in small.tags and big.lit != 0 and (
                    e.op != "-" or tag not in big.tags and (big.tags & alike or not big.tags <= {"const"})):
                if tag not in big.tags or e.op == "+":
                    return True
            if e.op == "+" and big.has("a:") and big.names("p:") & names and small.tags & alike or e.op == "-" and tag in small.tags and big.tags & alike and big.lit != 0:
                return True                                          # c >= a after c = a + b
    for f in sums:
        if f is not e and not f.wraps and (f.op == "-" or e.op == "+") and any(s.names("p:") & names and tag not in s.tags for s in (f.l, f.r)):
            return True
    return e.op != "-" and any(f[5].names("p:") & names and tag not in f[5].tags for _, f in a.flows(t))


def _d_legacy(a: Analysis) -> None:
    """Array length set by callers, and storage pointers that were never assigned (Solidity before 0.6 and 0.5)."""
    for t in a.traces:
        for w in t.of("write"):
            if not getattr(w, "size", False) or w.keys or a.guarded(t, w):
                continue
            indexed = [x.name for x in a.traces for y in x.of("write") if y.id.partition(".")[0] == w.id.partition(".")[0] and y.keys and any(k.has("p:") for k in y.keys)]
            tested = [l for c in (*(c.cond for c in t.of("check")), *(t.conds[arm] for arm in w.path if arm in t.conds)) for l in leaves(c)
                      if "len:" + w.id in cond_tags(l) and not (l[0] == "cmp" and l[1] in ("<=", ">=") and 0 in (l[2].lit, l[3].lit))]
            if indexed and (w.op == "pop" and not tested or w.op == "=" and w.value.has("p:")):
                a.hit("storage-write", "high", "firm", t, w, f"{t.name}() " + ("shrinks" if w.op == "pop" else "sets the length of") + f" {w.id}"
                      + (" without checking that it is not empty" if w.op == "pop" else " to a caller-chosen number") +
                      f"; with a huge length {_names(indexed)}() can reach every storage slot", state=w.id)
                break
        for e in t.of("stray"):
            a.hit("storage-pointer", "high", "firm", t, e, f"{e.name} ({e.typ}) has no data location and no value, so writing to it overwrites the first state variables")


def _d_owed(a: Analysis) -> None:
    """Payments that leave the balance untouched, and payments that one receiver can block."""
    for t in a.traces:
        for e, (way, kind, token, src, to, amount) in a.flows(t, "out"):
            if "sender" in to.tags and not t.of("write", "unknown") and amount.ref and not a.guarded(t, e) and any("sender" in k.tags for k in amount.keys):
                debits = [x.name for x in a.traces for w in x.of("write") if w.id == amount.ref and (w.op in ("-=", "delete") or w.op == "=" and w.value.lit == 0)]
                if debits:
                    a.hit("missing-debit", "high", "firm", t, e, f"{t.name}() pays {amount.ref}[msg.sender] and writes no state, so it can be repeated; {_names(debits)} reduces it",
                          state=amount.ref)
        for e in t.of("call"):
            if e.cls not in ("send", "low") or e.value is None or e.value.lit == 0 or a.own(t, e) or e.target.has("p:") or "sender" in e.target.tags:
                continue
            held = e.target.names("s:")
            must = e.method == "transfer" or getattr(e, "safe", False) or any(c.seq > e.seq and c.hard and any(v.call is e for v in cond_values(c.cond)) for c in t.of("check"))
            if not must or not held:
                continue
            replaced = [w for w in t.of("write") if w.seq > e.seq and w.id in held and not w.keys and "sender" in w.value.tags]
            looped = e.loops and [s for s in held if e.target.keys and any(w.op == "push" and "sender" in w.value.tags for _, w in a.writers.get(s, ()))]
            if replaced or looped:
                a.hit("push-payment", "medium", "firm", t, e, f"{t.name}() reverts when {_names(held)} refuses the ether; "
                      + ("that account was set by an earlier caller, who can keep the position for ever" if replaced else "any one registered account can block the payment of all others"))
                break


def _d_balance(a: Analysis) -> None:
    """Invariants that a donation breaks, and votes that a flash loan buys."""
    for t in a.traces:
        for c in t.of("check"):
            pairs = [(l, v, o) for l in conjuncts(c.cond) if l[0] == "cmp" for v, o in ((l[2], l[3]), (l[3], l[2]))]
            if c.hard and not a.guarded(t) and any(l[1] == "==" and "bal:this" in v.tags and "received" not in v.tags and "bal:this" not in o.tags and o.lit is None and (o.has("s:") or o.has("u:"))
                                                   and not v.has("s:") for l, v, o in pairs):
                a.hit("strict-balance", "medium", "firm", t, c, f"{t.name}() needs the live balance to equal a stored amount exactly; sending one unit to the contract makes it revert for ever")
            if re.match(r"_?(?:cast)?vote|propose|queue", t.name, re.I) and not a.flows(t, "in") and any(
                    v.call is not None and v.call.method in ("getVotes", "getCurrentVotes", "balanceOf") and any("sender" in x.tags for x in v.call.args) for _, v, _ in pairs):
                a.hit("flash-vote", "medium", "firm", t, c, f"{t.name}() trusts the balance the caller holds right now; borrowed tokens count, also for the length of one transaction")


def _d_pairs(a: Analysis) -> None:
    """What an entry function adds, an exit function must take away.

    Entry: credits a caller-keyed variable and others by the same amount. Exit: debits or clears
    that caller-keyed variable. A counter that the exit leaves alone is reported, unless it
    is a lifetime statistic by name or no exit at all touches it and none should.
    """
    for t in a.traces:
        adds = [w for w in t.of("write") if w.op == "+=" and w.value.has("p:") or w.op == "+=" and "value" in w.value.tags]
        anchor = next((w for w in adds if w.keys and any(user(k) for k in w.keys)), None)
        if anchor is None or a.guarded(t):
            continue
        amount = {x for x in anchor.value.tags if x[:2] in ("p:", "d:") or x == "value"}
        others = {w.id for w in adds if not overlap(w.id, anchor.id) and not w.keys and w.value.tags & amount and not _MONOTONE.search(w.id)}
        exits = [x for x in a.traces if x is not t and any(
            w.id == anchor.id and (w.op in ("-=", "delete") or w.op == "=" and w.value.lit == 0) for w in x.of("write"))]
        if not others or not exits:
            continue
        for sid in sorted(others):
            touch = [x for x in exits if any(overlap(w.id, sid) for w in x.of("write"))]
            for x in exits:
                if x in touch or not (a.flows(x) or x.of("write")):
                    continue
                if any(w.op == "+=" and w.id == anchor.id for w in x.of("write")) or x.of("unknown"):
                    continue                              # a transfer between accounts keeps the total
                w = next(w for w in x.of("write") if w.id == anchor.id)
                a.hit("accounting-asymmetry", "medium" if touch else "low", "firm" if touch else "tentative", x, w,
                      f"{t.name}() adds to {anchor.id} and {sid}; {x.name}() reduces {anchor.id} and leaves {sid}" +
                      (f", unlike {_names(y.name for y in touch)}" if touch else ""), state=sid, pair=[t.name, x.name])
                break


def _d_info(a: Analysis) -> None:
    for t in a.traces:
        if not a.guarded(t):
            continue
        for w in t.of("write"):
            if w.keys or w.op != "=" or not w.value.has("p:"):
                continue
            if not t.of("emit"):
                a.hit("missing-event", "info", "tentative", t, w, f"{t.name}() changes {w.id} and emits nothing")
            if w.typ == "address" and not any(0 in [v.lit for v in cond_values(c.cond)] and any(v.names("p:") & w.value.names("p:") for v in cond_values(c.cond))
                                              for c in t.of("check")):
                a.hit("zero-address", "info", "tentative", t, w, f"{t.name}() stores {_names(w.value.names('p:'))} in {w.id} unchecked")


_ALL = (_d_reentrancy, _d_flash, _d_lp, _d_callback, _d_access, _d_upgrade, _d_shadow, _d_vault, _d_spot, _d_oracle, _d_arithmetic, _d_signatures, _d_calls, _d_trades, _d_value,
        _d_loops, _d_misc, _d_secret, _d_wrap, _d_legacy, _d_owed, _d_balance, _d_pairs, _d_info)


def analyse(project: Project, info: bool = False) -> tuple:
    """``(analyses, hits)`` for every deployable contract in the project.

    A contract that others inherit from is analysed on its own only when it can be deployed.
    The same source line reached through several functions or children is reported once.
    """
    budget = [6_000_000]
    todo = [c for c in project.contracts() if not (c.unit.vendor or c.unit.skip) and c.kind in ("contract", "abstract contract")
            and (id(c) not in project.children or c.kind == "contract")]
    rank = ("info", "low", "medium", "high")
    out, best = [], {}
    for c in todo:
        if budget[0] <= 0:
            project.notes.append("analysis budget used up; not analysed: " + c.name)
            continue
        a = Analysis(project, c, budget)
        out.append(a)
        for h in a.run():
            if h.severity == "info" and not info:
                continue
            key = (h.kind, h.unit.name, h.line, h.title)
            old = best.get(key)
            if old is None:
                best[key] = h
            else:
                if rank.index(h.severity) > rank.index(old.severity):
                    h.detail["also"] = old.detail.get("also", [])
                    best[key], old, h = h, h, old
                if h.where != old.where and h.where not in old.detail.setdefault("also", []) and len(old.detail["also"]) < 10:
                    old.detail["also"].append(h.where)
    for a in out:
        for t in (*a.traces, *a.views):
            if t.truncated:
                project.notes.append(f"{t.label}: too large to walk completely")
    return out, list(best.values())
