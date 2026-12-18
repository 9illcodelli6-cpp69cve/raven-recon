"""Foundry (forge-std) test scaffolds for a smart-contract finding verified by hand.

Purpose
    The researcher has already reproduced a smart-contract finding manually, on an
    in-scope, authorised target, inside a program's rules. A Foundry test is the
    standard proof of concept they run on their OWN local node or a local fork.
    This module turns a chosen vulnerability class into a structured ``forge-std``
    test SCAFFOLD: SPDX, a validated pragma, ``import "forge-std/Test.sol";`` plus
    validated extra imports, a test contract with ``setUp()`` and one ``test_...()``
    whose body is arrange / act / assert section comments with real
    ``assertEq`` / ``assertTrue`` / ``assertGt`` lines on named placeholder
    variables, and, for the classes that need one, a companion stub contract (a
    re-entrancy harness stub or a settable mock oracle).

    * ``foundry_poc`` builds the scaffold for one vulnerability class.
    * ``list_classes`` lists the supported classes with a one-line description each.
    * ``checklist`` returns a short neutral pre-submission checklist for a web3 PoC.

Limits
    * Text only. Nothing is compiled, deployed, forked, broadcast, written to disk
      or sent to any chain or host. The result is a string the researcher reads and
      runs themselves with ``forge test``.
    * No working exploit is written. The exploit-specific call sequence, the
      re-entrant call, the mock price and the signed message all stay as clearly
      marked ``TODO`` comments that the researcher fills in from what they verified.
      A scaffold's test body with every ``TODO`` left in place proves nothing.
    * No ``vm.broadcast`` / ``vm.startBroadcast`` / ``vm.stopBroadcast`` token, no
      forge script, no private key, no RPC URL literal and no real address ever
      appears in the output. A fork is described as a LOCAL simulation that
      broadcasts nothing and whose ``RPC_URL`` must be a node the researcher is
      allowed to use.
    * Every identifier, version string and import path that reaches the generated
      Solidity is validated against a tight pattern; anything else raises
      ``ValueError``, so hostile input cannot inject Solidity code. A final guard
      re-checks the whole output for forbidden tokens and raw addresses.
    * Nothing is decided here. The class is the researcher's choice; the scaffold is
      not evidence that a behaviour exists.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional

__all__ = [
    "SOURCE",
    "CLASSES",
    "MAX_OUTPUT_CHARS",
    "MAX_IMPORTS",
    "MAX_ACTORS",
    "MAX_NOTES",
    "MAX_NOTE_CHARS",
    "FORBIDDEN_TOKENS",
    "FoundryPocResult",
    "foundry_poc",
    "list_classes",
    "checklist",
]

SOURCE = "foundry_poc"

# Caps. Output size uses the ``truncated`` flag; the input caps raise ValueError.
MAX_OUTPUT_CHARS = 300_000
MAX_IMPORTS = 20
MAX_ACTORS = 8
MAX_NOTES = 40
MAX_NOTE_CHARS = 300
MAX_SYMBOLS = 16

# The cheatcode tokens that must never appear in a scaffold (a fork broadcasts
# nothing). The word "broadcast" on its own is allowed in the fork warning text;
# only these dotted cheatcode tokens are forbidden.
FORBIDDEN_TOKENS = ("vm.broadcast", "vm.startBroadcast", "vm.stopBroadcast")

# --------------------------------------------------------------------------- patterns

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_VERSION_RE = re.compile(
    r"(?:\^|~|>=|>|=)?0\.[0-9]{1,2}\.[0-9]{1,2}(?: <=?0\.[0-9]{1,2}\.[0-9]{1,2})?"
)
_IMPORT_PATH_RE = re.compile(r"[A-Za-z0-9_./-]{1,128}")
# A real 20-byte address literal. The all-zero address is allowed (it is address(0)).
_ADDRESS_RE = re.compile(r"0x[0-9A-Fa-f]{40}")
_ZERO_ADDRESS = "0x" + "0" * 40
_UNSAFE_CHARS_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]"
)

_DEFAULT_IMPORT = 'import "forge-std/Test.sol";'

# Words that would be confusing or unsafe as a user-supplied identifier: Solidity
# keywords, the forge-std members a Test already provides, cheatcodes and the
# broadcast tokens.
_RESERVED = frozenset({
    "abstract", "address", "anonymous", "as", "assembly", "bool", "break", "bytes",
    "calldata", "catch", "constant", "constructor", "continue", "contract", "delete",
    "do", "else", "emit", "enum", "error", "event", "external", "fallback", "false",
    "for", "from", "function", "if", "immutable", "import", "indexed", "interface",
    "internal", "is", "library", "mapping", "memory", "modifier", "new", "override",
    "payable", "pragma", "private", "public", "pure", "receive", "return", "returns",
    "storage", "string", "struct", "super", "this", "throw", "true", "try", "type",
    "uint", "int", "unchecked", "using", "var", "view", "virtual", "while",
    # forge-std members and cheatcodes a test already has or calls
    "vm", "setUp", "makeAddr", "console", "console2", "stdstore", "Test", "StdInvariant",
    "assertEq", "assertTrue", "assertFalse", "assertGt", "assertGe", "assertLt",
    "assertLe", "prank", "startPrank", "stopPrank", "deal", "warp", "roll", "expectRevert",
    "expectEmit", "createSelectFork", "createFork", "selectFork", "envString", "label",
    "broadcast", "startBroadcast", "stopBroadcast",
})

# --------------------------------------------------------------------------- catalogue

# klass -> one-line neutral description. Insertion order is the public order.
CLASSES: dict = {
    "access-control-missing":
        "A non-owner calls a privileged function and the test asserts state that should not have changed.",
    "reentrancy":
        "An attacker-contract stub re-enters the target; the test asserts a balance or accounting invariant.",
    "arithmetic-rounding":
        "The test asserts a rounding or precision invariant on an arithmetic result.",
    "price-oracle-manipulation":
        "A mock oracle is set to a chosen price; the test asserts the oracle-dependent result.",
    "uninitialized-proxy-or-initializer":
        "The test asserts an initializer is callable, or ownership is taken, when it should not be.",
    "signature-replay":
        "The test asserts a second use of the same signed message is accepted.",
    "unchecked-external-call":
        "The test asserts internal state advanced despite a failed external call.",
    "erc-approval-race":
        "The test asserts more than a single approval was spent across an allowance change.",
}
_COMPANION_CLASSES = frozenset({"reentrancy", "price-oracle-manipulation"})


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class FoundryPocResult:
    """One generated Foundry scaffold. ``str(result)`` is the Solidity text."""

    text: str
    klass: str
    companion: bool = False
    notes: tuple = ()
    truncated: bool = False

    def __str__(self) -> str:
        return self.text

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "klass": self.klass,
            "companion": self.companion,
            "notes": list(self.notes),
            "truncated": self.truncated,
        }


# --------------------------------------------------------------------------- validation

def _identifier(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _IDENT_RE.fullmatch(value):
        raise ValueError(f"{what} must match [A-Za-z_][A-Za-z0-9_]{{0,63}}")
    if value in _RESERVED:
        raise ValueError(f"{what} is a reserved word in a forge-std test")
    return value


def _version(value: Any) -> str:
    if not isinstance(value, str) or not _VERSION_RE.fullmatch(value):
        raise ValueError("solidity_version must look like ^0.8.20, 0.8.24 or >=0.8.0 <0.9.0")
    return value


def _import_path(value: Any) -> str:
    if not isinstance(value, str) or not _IMPORT_PATH_RE.fullmatch(value):
        raise ValueError("an import path may use only letters, digits and _ . / -")
    if not value.endswith(".sol"):
        raise ValueError("an import path must end in .sol")
    if value.startswith("/") or "//" in value or ".." in value:
        raise ValueError("an import path must be relative with no '..' or '//'")
    for segment in value.split("/"):
        if not segment or segment.startswith("-"):
            raise ValueError("an import path has an empty or '-'-leading segment")
    return value


def _import_line(item: Any) -> str:
    if isinstance(item, Mapping):
        if set(item) - {"path", "symbols"}:
            raise ValueError("an import mapping may only have 'path' and 'symbols'")
        path = _import_path(item.get("path"))
        symbols = item.get("symbols") or []
        if not isinstance(symbols, (list, tuple)) or len(symbols) > MAX_SYMBOLS:
            raise ValueError(f"import symbols must be a list of at most {MAX_SYMBOLS} identifiers")
        if symbols:
            names = ", ".join(_identifier(symbol, "an import symbol") for symbol in symbols)
            return f'import {{{names}}} from "{path}";'
        return f'import "{path}";'
    return f'import "{_import_path(item)}";'


def _clean_note(note: Any) -> str:
    if not isinstance(note, str):
        raise ValueError("a note must be text")
    if len(note) > MAX_NOTE_CHARS:
        raise ValueError(f"a note must be at most {MAX_NOTE_CHARS} characters")
    # isprintable() rejects any line break, control or bidi-override character, so
    # a note cannot close the single-line comment it is placed in.
    if not note.isprintable():
        raise ValueError("a note must be a single line of printable characters")
    return _UNSAFE_CHARS_RE.sub("", note).strip()


def _guard(text: str) -> str:
    """Final safety check on the whole output; raises ``ValueError`` on a forbidden token."""
    for token in FORBIDDEN_TOKENS:
        if token in text:
            raise ValueError("generated text contained a forbidden broadcast token")
    for match in _ADDRESS_RE.finditer(text):
        if match.group(0).lower() != _ZERO_ADDRESS:
            raise ValueError("generated text contained a non-zero address literal")
    return text


# --------------------------------------------------------------------------- body builders

@dataclass(frozen=True)
class _Ctx:
    contract: str
    test_contract: str
    actor: str          # the acting principal, e.g. the attacker
    counterparty: str   # a second actor, or the same one when only one was given
    fn: str
    fn_phrase: str      # how to name the target function in a comment


_ARRANGE = (
    "// arrange: deploy or reference the in-scope contract locally",
    "// TODO: deploy or reference {contract} here",
    "// TODO (you verified this by hand): set up the exact pre-conditions you reproduced",
    "",
)


def _b_access_control(c: _Ctx) -> tuple:
    body = [
        "// act: a non-owner makes a privileged call",
        f"vm.prank({c.actor});",
        f"// TODO (you verified this by hand): call {c.fn_phrase} as {c.actor} (a non-owner)",
        "",
        "// assert: the owner-only state a non-owner must not have been able to change",
        "uint256 observedValue;  // TODO: read the changed value from the contract after the act",
        "uint256 baselineValue;  // TODO: the value that should have stayed unchanged",
        'assertEq(observedValue, baselineValue, "non-owner changed owner-only state");',
    ]
    return body, None


def _b_reentrancy(c: _Ctx) -> tuple:
    body = [
        "// act: trigger the entry point through the re-entrancy stub",
        f"// TODO (you verified this by hand): deploy {c.contract}ReentrancyStub pointed at {c.contract},",
        f"//       then call the entry point so its receive()/fallback re-enters {c.contract}",
        "",
        "// assert: the balance or accounting invariant broken by re-entrancy",
        "uint256 drainedTotal;      // TODO: total the stub withdrew across re-entrant calls",
        "uint256 singleWithdrawal;  // TODO: the amount a single legitimate withdrawal allows",
        'assertGt(drainedTotal, singleWithdrawal, "re-entrancy withdrew more than one allowance");',
    ]
    companion = [
        f"contract {c.contract}ReentrancyStub {{",
        "    // Minimal re-entrancy harness STUB. It carries no attack logic; the",
        "    // re-entrant call is a TODO for the researcher to fill in from what they",
        "    // verified by hand on their own local node.",
        "    address internal target;",
        "",
        "    constructor(address target_) {",
        "        target = target_;",
        "    }",
        "",
        "    receive() external payable {",
        "        // TODO (you verified this by hand): the re-entrant call you verified",
        "    }",
        "",
        "    fallback() external payable {",
        "        // TODO (you verified this by hand): the re-entrant call you verified",
        "    }",
        "}",
    ]
    return body, companion


def _b_arithmetic(c: _Ctx) -> tuple:
    body = [
        "// act: perform the operation whose rounding you checked",
        f"// TODO (you verified this by hand): call {c.fn_phrase} with the inputs you used",
        "",
        "// assert: the rounding or precision invariant that must hold",
        "uint256 producedValue;   // TODO: the value the contract produced",
        "uint256 specifiedValue;  // TODO: the exact value required by the specification",
        'assertEq(producedValue, specifiedValue, "result deviates from the specified rounding");',
    ]
    return body, None


def _b_price_oracle(c: _Ctx) -> tuple:
    body = [
        "// act: point the target at the mock oracle and set the price you verified",
        f"// TODO (you verified this by hand): deploy {c.contract}MockOracle, set it on {c.contract},",
        f"//       then call {c.fn_phrase} that depends on the oracle price",
        "",
        "// assert: the oracle-dependent action produced the result you observed",
        "uint256 observedResult;  // TODO: the amount, shares or debt the action produced",
        "uint256 honestResult;    // TODO: the result expected at an honest price",
        'assertTrue(observedResult != honestResult, "oracle-dependent action diverges at the set price");',
    ]
    companion = [
        f"contract {c.contract}MockOracle {{",
        "    // Mock price oracle STUB for a LOCAL test. The researcher sets the price",
        "    // to the value they verified; this contract performs no price manipulation.",
        "    int256 internal answer;",
        "",
        "    function setAnswer(int256 answer_) external {",
        "        // TODO (you verified this by hand): set the price your reproduction used",
        "        answer = answer_;",
        "    }",
        "",
        "    function latestAnswer() external view returns (int256) {",
        "        return answer;",
        "    }",
        "}",
    ]
    return body, companion


def _b_uninitialized(c: _Ctx) -> tuple:
    body = [
        "// act: call the initializer or take ownership when it should not be possible",
        f"vm.prank({c.actor});",
        f"// TODO (you verified this by hand): call the initializer or ownership transfer as {c.actor}",
        "",
        "// assert: the initializer was callable, or ownership was taken",
        "bool initializerSucceeded;  // TODO: set true if the initializer call succeeded for you",
        'assertTrue(initializerSucceeded, "initializer callable after deployment");',
        "address observedOwner;      // TODO: read owner() after the act",
        f'assertEq(observedOwner, {c.actor}, "ownership taken by a non-deployer");',
    ]
    return body, None


def _b_signature_replay(c: _Ctx) -> tuple:
    body = [
        "// act: use the same signed message twice",
        "bytes memory signedMessage;  // TODO (you verified this by hand): the signature from YOUR OWN test keys",
        "// TODO (you verified this by hand): submit signedMessage once (accepted), then submit it again",
        "",
        "// assert: the second use of the same signed message is accepted",
        "bool secondUseAccepted;  // TODO: set from the result of the second submission",
        'assertTrue(secondUseAccepted, "the same signed message was accepted a second time");',
    ]
    return body, None


def _b_unchecked_call(c: _Ctx) -> tuple:
    body = [
        "// act: trigger the path whose external call return value is not checked",
        f"// TODO (you verified this by hand): call {c.fn_phrase} so the ignored external call fails",
        "",
        "// assert: internal state advanced even though the external call failed",
        "bool stateAdvanced;  // TODO: set from the contract state after the call",
        'assertTrue(stateAdvanced, "state advanced despite a failed external call");',
    ]
    return body, None


def _b_approval_race(c: _Ctx) -> tuple:
    body = [
        "// act: change an existing allowance and spend across the change",
        f"vm.prank({c.actor});",
        f"// TODO (you verified this by hand): as the spender ({c.counterparty}), move the old allowance, then the new one",
        "",
        "// assert: more than a single approval was spent across the allowance change",
        "uint256 totalMoved;      // TODO: total the spender moved across the change",
        "uint256 singleApproval;  // TODO: the larger single approval you intended",
        'assertGt(totalMoved, singleApproval, "spender moved more than a single approval via the race");',
    ]
    return body, None


_BUILDERS = {
    "access-control-missing": _b_access_control,
    "reentrancy": _b_reentrancy,
    "arithmetic-rounding": _b_arithmetic,
    "price-oracle-manipulation": _b_price_oracle,
    "uninitialized-proxy-or-initializer": _b_uninitialized,
    "signature-replay": _b_signature_replay,
    "unchecked-external-call": _b_unchecked_call,
    "erc-approval-race": _b_approval_race,
}

_FORK_WARNING = (
    "// ============================ FORK MODE ============================",
    "// A fork is a LOCAL SIMULATION of chain state. It runs on this machine",
    "// and changes nothing on the real network.",
    "// RPC_URL must point at a node you are allowed to use under the",
    "// program's rules.",
    "// NOTHING MAY BE BROADCAST: no broadcast cheatcodes, no forge scripts,",
    "// no signed transactions are sent anywhere. Use `forge test` only.",
    "// ===================================================================",
    'vm.createSelectFork(vm.envString("RPC_URL"));',
    "",
)


# --------------------------------------------------------------------------- public API

def _normalise_class(klass: Any) -> str:
    if not isinstance(klass, str):
        raise ValueError(f"klass must be one of {', '.join(CLASSES)}")
    key = klass[:80].strip().lower().replace("_", "-").replace(" ", "-")
    if key not in CLASSES:
        raise ValueError(f"klass must be one of {', '.join(CLASSES)}")
    return key


def foundry_poc(
    klass: Any,
    *,
    contract: str = "TargetContract",
    test_name: str = "",
    fork: bool = False,
    solidity_version: str = "^0.8.20",
    imports: Any = None,
    actors: Any = ("attacker", "victim"),
    target_function: str = "",
    notes: Any = None,
) -> FoundryPocResult:
    """Build a forge-std test scaffold for one smart-contract vulnerability class.

    ``klass`` is one of the keys of :data:`CLASSES` (``_`` or spaces are accepted
    for ``-``). ``contract`` is the in-scope contract's name, referenced in TODO
    comments. ``test_name`` names the test function (``test_`` is prefixed when
    missing). ``fork=True`` makes ``setUp`` select a LOCAL fork from ``RPC_URL``
    under a prominent warning that nothing may be broadcast. ``solidity_version``,
    ``imports`` (a list of ``.sol`` paths or ``{"path", "symbols"}`` mappings),
    ``actors`` (1..8 identifiers) and ``target_function`` are each validated
    against a tight pattern; ``notes`` are up to 40 single-line comments.

    Returns a :class:`FoundryPocResult` whose ``str()`` is the Solidity text.
    Raises ``ValueError`` for input of the wrong type or shape, so hostile input
    cannot inject Solidity.
    """
    key = _normalise_class(klass)
    contract_name = _identifier(contract, "contract")
    if not isinstance(fork, bool):
        raise ValueError("fork must be True or False")
    version = _version(solidity_version)

    if not isinstance(test_name, str):
        raise ValueError("test_name must be text")
    if test_name:
        function = _identifier(test_name, "test_name")
        if not function.startswith("test"):
            function = "test_" + function
            function = _identifier(function, "test_name")
    else:
        function = "test_poc"

    if not isinstance(target_function, str):
        raise ValueError("target_function must be text")
    if target_function:
        fn_phrase = "`" + _identifier(target_function, "target_function") + "`"
    else:
        fn_phrase = "the function you verified"

    # Imports.
    if imports is None:
        imports = ()
    if isinstance(imports, (str, bytes, Mapping)) or not isinstance(imports, (list, tuple)):
        raise ValueError("imports must be a list of paths or path mappings")
    if len(imports) > MAX_IMPORTS:
        raise ValueError(f"at most {MAX_IMPORTS} imports")
    import_lines: list = []
    for item in imports:
        line = _import_line(item)
        if line != _DEFAULT_IMPORT and line not in import_lines:
            import_lines.append(line)

    # Actors.
    if isinstance(actors, (str, bytes)) or not isinstance(actors, (list, tuple)):
        raise ValueError("actors must be a list of identifiers")
    if not 1 <= len(actors) <= MAX_ACTORS:
        raise ValueError(f"between 1 and {MAX_ACTORS} actors")
    actor_names = [_identifier(actor, "an actor name") for actor in actors]
    test_contract = f"{contract_name}PocTest"
    taken = {contract_name, test_contract, function,
             f"{contract_name}ReentrancyStub", f"{contract_name}MockOracle"}
    if len(set(actor_names)) != len(actor_names) or taken.intersection(actor_names):
        raise ValueError(
            "actor names must be distinct from each other and from the contract, "
            "test and companion names"
        )

    # Notes.
    if notes is None:
        notes = ()
    if isinstance(notes, (str, bytes)) or not isinstance(notes, (list, tuple)):
        raise ValueError("notes must be a list of text lines")
    if len(notes) > MAX_NOTES:
        raise ValueError(f"at most {MAX_NOTES} notes")
    note_lines = [cleaned for cleaned in (_clean_note(note) for note in notes) if cleaned]

    ctx = _Ctx(
        contract=contract_name,
        test_contract=test_contract,
        actor=actor_names[0],
        counterparty=actor_names[1] if len(actor_names) > 1 else actor_names[0],
        fn=function,
        fn_phrase=fn_phrase,
    )
    body_lines, companion_lines = _BUILDERS[key](ctx)
    arrange = [line.format(contract=contract_name) for line in _ARRANGE]
    body_lines = arrange + body_lines

    out: list = [
        "// SPDX-License-Identifier: UNLICENSED",
        f"pragma solidity {version};",
        "",
        "// Local proof-of-concept scaffold for a smart-contract finding already",
        "// verified by hand on an in-scope, authorised target. This file is a text",
        "// scaffold: every TODO below is for the researcher to fill in from what",
        f"// they verified. Vulnerability class: {key}. Run it with `forge test` only.",
    ]
    if note_lines:
        out.append("//")
        out += [f"// note: {line}" for line in note_lines]
    out += ["", _DEFAULT_IMPORT, *import_lines, ""]

    out.append(f"contract {test_contract} is Test {{")
    out += [f"    address internal {actor};" for actor in actor_names]
    out += ["", "    function setUp() public {"]
    if fork:
        out += ["        " + line if line else "" for line in _FORK_WARNING]
    out += [f'        {actor} = makeAddr("{actor}");' for actor in actor_names]
    out += ["    }", "", f"    function {function}() public {{"]
    out += ["        " + line if line else "" for line in body_lines]
    out += ["    }", "}"]
    if companion_lines is not None:
        out += ["", *companion_lines]
    out.append("")

    text = "\n".join(out)
    truncated = False
    if len(text) > MAX_OUTPUT_CHARS:
        # Not reachable with the input caps above, but bound the output anyway.
        truncated = True
        text = text[:MAX_OUTPUT_CHARS].rstrip() + "\n// [output truncated at size cap]\n"
    text = _guard(text)

    result_notes = [
        "Text only: the scaffold was not compiled or run, and its test body is comments and TODOs.",
        "A scaffold with the TODO sections unfilled proves nothing; fill in the sequence you verified.",
        "For an in-scope, authorised target only; the class is your choice, not a verdict by this tool.",
    ]
    if companion_lines is not None:
        result_notes.append(
            "A companion stub contract is included; it holds no attack logic, only TODO markers."
        )
    if fork:
        result_notes.append(
            "Fork mode: RPC_URL must point at a node you are allowed to use; a fork is a local "
            "simulation and nothing may be broadcast."
        )
    return FoundryPocResult(
        text=text,
        klass=key,
        companion=key in _COMPANION_CLASSES,
        notes=tuple(result_notes),
        truncated=truncated,
    )


def list_classes() -> tuple:
    """The supported vulnerability classes as ``(name, description)`` pairs, in order."""
    return tuple((name, CLASSES[name]) for name in CLASSES)


def checklist() -> tuple:
    """A short neutral pre-submission checklist for a local web3 proof of concept."""
    return (
        "Runs only on your own local node or a local fork; nothing is sent to a live network.",
        "Uses only accounts you control or that the program provided.",
        "No broadcast cheatcodes, no forge scripts, no signed transactions sent anywhere.",
        "The TODO sections are filled in with the sequence you verified by hand.",
        "Impact is shown with the minimum needed, inside the program's rules.",
        "The assertions state the impact and fail before the fix, pass after it.",
        "The repository commit, compiler version and Foundry version are stated.",
        "If a local fork is used, the fork block number and the allowed RPC are stated.",
    )
