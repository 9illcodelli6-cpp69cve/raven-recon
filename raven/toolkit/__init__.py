"""RAVEN offline toolkit: one registry for every offline analysis operation.

The packages ``raven.analyzers``, ``raven.importers``, ``raven.reportkit`` and
``raven.reqlab`` hold many small, pure functions.  This package gives them one
uniform front door so the local API, the CLI, the web UI and the agent tools
all call the same code the same way:

    >>> from raven import toolkit
    >>> [op.id for op in toolkit.list_operations()][:1]      # doctest: +SKIP
    >>> toolkit.run_operation("reqlab.encode", {"codec": "base64", "data": "hi"})  # doctest: +SKIP

Contract
--------
* An operation is OFFLINE.  It works on text or data the caller supplies
  (captured responses, exported files, drafts).  It must not open sockets,
  spawn processes, read or write files, or build traffic for sending.  Anything
  that touches a target stays on RAVEN's single scoped sender; nothing in this
  package is a way around it.
* ``run_operation`` never raises for bad input.  It returns an envelope:
  ``{"ok": True, "operation": id, "result": ..., "elapsed_ms": n}`` or
  ``{"ok": False, "operation": id, "error": {"code": ..., "message": ...}}``.
* Results are JSON-safe and bounded.  Signals are review candidates for a
  human, never a verdict.
* Built-in operations live in ``raven/toolkit/ops_*.py``.  Each such module
  exposes ``operations() -> list[Operation]``.  They are imported lazily and
  one broken module never breaks the others (see ``load_errors()``).
"""
from __future__ import annotations

import base64
import dataclasses
import importlib
import json
import math
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

__all__ = [
    "GROUPS", "PARAM_TYPES", "Param", "Operation", "OpContext", "ToolkitError",
    "register", "unregister", "get_operation", "list_operations", "describe",
    "describe_all", "run_operation", "to_jsonable", "load_errors",
    "reset_registry", "BUILTIN_MODULES", "MAX_INPUT_CHARS", "MAX_OUTPUT_CHARS",
]

GROUPS: Tuple[str, ...] = ("analyzers", "importers", "reportkit", "reqlab")
PARAM_TYPES: Tuple[str, ...] = (
    "string",    # short single-line text
    "text",      # long text (a body, a file's content)
    "integer",
    "number",
    "boolean",
    "enum",      # one of ``choices``
    "json",      # any JSON value (object, array, ...); a JSON string is parsed
    "headers",   # {"Name": "value"} object, [["Name", "value"], ...] or raw header text
    "list",      # array of strings; a newline-separated string is split
)

MAX_INPUT_CHARS = 4_000_000       # total size of one call's parameters
MAX_OUTPUT_CHARS = 2_000_000      # serialized size of one result
MAX_STRING_PARAM = 4_096
MAX_LIST_ITEMS = 50_000
_MAX_DEPTH = 40
_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")

# Imported on first use, in this order.  A missing module is fine.
BUILTIN_MODULES: Tuple[str, ...] = (
    "ops_analyzers_http",
    "ops_analyzers_recon",
    "ops_importers",
    "ops_reportkit",
    "ops_reqlab",
    "ops_extra_analyzers",
    "ops_extra_importers",
    "ops_extra_report",
    "ops_extra",
    "ops_hunt_access",
    "ops_hunt_surface",
    "ops_hunt_web3",
    "ops_hunt_report",
    "ops_hunt_upload",
    "ops_hunt_poc",
    "ops_hunt_vulns",
    "ops_hunt_web",
    "ops_hunt_inject",
    "ops_more_formats",
    "ops_hunt_web2",
    "ops_more_formats2",
    "ops_hunt_inject2",
    "ops_more_formats3",
    "ops_hunt_inject3",
    "ops_more_formats4",
    "ops_hunt_inject4",
    "ops_more_formats5",
    "ops_hunt_web5",
    "ops_more_formats6",
    "ops_hunt_inject5",
    "ops_more_formats7",
    "ops_hunt_web6",
    "ops_more_formats8",
    "ops_hunt_web7",
    "ops_more_formats9",
    "ops_hunt_web8",
    "ops_more_formats10",
    "ops_hunt_web9",
    "ops_more_formats11",
    "ops_hunt_web10",
    "ops_more_formats12",
    "ops_hunt_web11",
    "ops_more_formats13",
    "ops_more_formats14",
    "ops_more_formats15",
    "ops_more_formats16",
    "ops_more_formats17",
    "ops_more_formats18",
    "ops_more_formats19",
)


class ToolkitError(ValueError):
    """Bad input for an operation.  ``code`` is a short machine-readable id."""

    def __init__(self, message: str, code: str = "invalid_input"):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Param:
    name: str
    type: str = "string"
    required: bool = False
    default: Any = None
    description: str = ""
    choices: Tuple[str, ...] = ()
    max_chars: int = 0            # 0 = the default cap for the type

    def __post_init__(self):
        if not _NAME_RE.match(self.name or ""):
            raise ValueError(f"bad parameter name: {self.name!r}")
        if self.type not in PARAM_TYPES:
            raise ValueError(f"bad parameter type: {self.type!r}")
        if self.type == "enum" and not self.choices:
            raise ValueError(f"enum parameter {self.name!r} needs choices")

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"name": self.name, "type": self.type, "required": self.required,
                               "description": self.description}
        if self.default is not None:
            out["default"] = self.default
        if self.choices:
            out["choices"] = list(self.choices)
        return out


@dataclass
class OpContext:
    """What an operation may know about its surroundings.

    ``scope`` is the active workspace's ``raven.scope.Scope`` or ``None``.  An
    operation may use it only to FILTER or LABEL data (for example to drop
    out-of-scope URLs from an import); it never widens scope.
    ``now`` is an injectable clock (epoch seconds) for deterministic output.
    """
    scope: Any = None
    now: Optional[float] = None
    actor: str = "local"          # "local" | "agent" | "cli"; informational


@dataclass(frozen=True)
class Operation:
    id: str                       # "<group>.<name>", for example "analyzers.csp"
    title: str
    summary: str
    run: Callable[[Dict[str, Any], OpContext], Any]
    params: Tuple[Param, ...] = ()
    returns: str = "json"         # "signals" | "json" | "text" (a hint for UIs)
    tags: Tuple[str, ...] = ()
    example: Optional[Mapping[str, Any]] = None

    def __post_init__(self):
        if not _ID_RE.match(self.id or ""):
            raise ValueError(f"bad operation id: {self.id!r}")
        if self.group not in GROUPS:
            raise ValueError(f"operation {self.id!r}: unknown group {self.group!r}")
        if not callable(self.run):
            raise ValueError(f"operation {self.id!r}: run is not callable")
        names = [p.name for p in self.params]
        if len(names) != len(set(names)):
            raise ValueError(f"operation {self.id!r}: duplicate parameter names")
        if self.returns not in ("signals", "json", "text"):
            raise ValueError(f"operation {self.id!r}: bad returns {self.returns!r}")

    @property
    def group(self) -> str:
        return self.id.split(".", 1)[0]


# --------------------------------------------------------------------------- registry

_LOCK = threading.RLock()
_REGISTRY: Dict[str, Operation] = {}
_LOADED = False
_LOAD_ERRORS: Dict[str, str] = {}


def _load_builtins() -> None:
    global _LOADED
    with _LOCK:
        if _LOADED:
            return
        _LOADED = True
        for name in BUILTIN_MODULES:
            try:
                module = importlib.import_module(f"{__name__}.{name}")
            except ModuleNotFoundError as exc:
                if exc.name != f"{__name__}.{name}":
                    _LOAD_ERRORS[name] = type(exc).__name__
                continue
            except Exception as exc:  # one broken module never breaks the rest
                _LOAD_ERRORS[name] = type(exc).__name__
                continue
            try:
                for op in module.operations():
                    if isinstance(op, Operation) and op.id not in _REGISTRY:
                        _REGISTRY[op.id] = op
            except Exception as exc:
                _LOAD_ERRORS[name] = type(exc).__name__


def load_errors() -> Dict[str, str]:
    """Built-in modules that failed to load: ``{module: exception class name}``."""
    _load_builtins()
    with _LOCK:
        return dict(_LOAD_ERRORS)


def register(op: Operation, *, replace_existing: bool = False) -> Operation:
    if not isinstance(op, Operation):
        raise TypeError("register() needs an Operation")
    _load_builtins()
    with _LOCK:
        if op.id in _REGISTRY and not replace_existing:
            raise ValueError(f"operation already registered: {op.id}")
        _REGISTRY[op.id] = op
    return op


def unregister(op_id: str) -> bool:
    _load_builtins()
    with _LOCK:
        return _REGISTRY.pop(op_id, None) is not None


def reset_registry() -> None:
    """Forget everything and reload the built-ins on next use (for tests)."""
    global _LOADED
    with _LOCK:
        _REGISTRY.clear()
        _LOAD_ERRORS.clear()
        _LOADED = False


def get_operation(op_id: str) -> Optional[Operation]:
    _load_builtins()
    with _LOCK:
        return _REGISTRY.get(op_id) if isinstance(op_id, str) else None


def list_operations(group: Optional[str] = None) -> List[Operation]:
    _load_builtins()
    with _LOCK:
        ops = sorted(_REGISTRY.values(), key=lambda o: o.id)
    return [o for o in ops if group is None or o.group == group]


def describe(op: Operation) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "id": op.id, "group": op.group, "title": op.title, "summary": op.summary,
        "returns": op.returns, "tags": list(op.tags),
        "params": [p.to_dict() for p in op.params],
    }
    if op.example is not None:
        out["example"] = to_jsonable(dict(op.example))
    return out


def describe_all(group: Optional[str] = None) -> Dict[str, Any]:
    ops = list_operations(group)
    return {"count": len(ops), "groups": list(GROUPS), "operations": [describe(o) for o in ops]}


# --------------------------------------------------------------------------- JSON safety

def to_jsonable(value: Any, *, _depth: int = 0) -> Any:
    """Turn dataclasses, tuples, sets and bytes into plain JSON-safe values."""
    if _depth > _MAX_DEPTH:
        return "…[too deep]"
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return {"base64": base64.b64encode(raw).decode("ascii")}
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict) and not isinstance(value, type):
        try:
            return to_jsonable(to_dict(), _depth=_depth + 1)
        except TypeError:
            pass
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: to_jsonable(getattr(value, f.name), _depth=_depth + 1)
                for f in dataclasses.fields(value)}
    if isinstance(value, Mapping):
        return {str(k): to_jsonable(v, _depth=_depth + 1) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        items = [to_jsonable(v, _depth=_depth + 1) for v in value]
        try:
            return sorted(items, key=lambda x: (type(x).__name__, x))
        except TypeError:
            return sorted(items, key=repr)
    if isinstance(value, (list, tuple)) or hasattr(value, "__iter__"):
        return [to_jsonable(v, _depth=_depth + 1) for v in value]
    return str(value)


# --------------------------------------------------------------------------- parameters

def _parse_header_text(text: str) -> List[List[str]]:
    pairs: List[List[str]] = []
    for line in text.replace("\r\n", "\n").split("\n"):
        if not line.strip() or ":" not in line:
            continue
        name, value = line.split(":", 1)
        pairs.append([name.strip(), value.strip()])
    return pairs


def _coerce(param: Param, value: Any) -> Any:
    kind = param.type
    label = f"parameter {param.name!r}"
    if kind in ("string", "text", "enum"):
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise ToolkitError(f"{label} must be a string")
        text = str(value)
        cap = param.max_chars or (MAX_STRING_PARAM if kind != "text" else MAX_INPUT_CHARS)
        if len(text) > cap:
            raise ToolkitError(f"{label} is too long (limit {cap} characters)", "too_large")
        if kind == "enum" and text not in param.choices:
            raise ToolkitError(f"{label} must be one of: {', '.join(param.choices)}")
        return text
    if kind == "integer":
        if isinstance(value, bool):
            raise ToolkitError(f"{label} must be an integer")
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, str) and re.fullmatch(r"\s*[+-]?\d{1,18}\s*", value):
            return int(value)
        raise ToolkitError(f"{label} must be an integer")
    if kind == "number":
        if isinstance(value, bool):
            raise ToolkitError(f"{label} must be a number")
        if isinstance(value, (int, float)):
            number = float(value)
        elif isinstance(value, str):
            try:
                number = float(value.strip())
            except ValueError:
                raise ToolkitError(f"{label} must be a number") from None
        else:
            raise ToolkitError(f"{label} must be a number")
        if not math.isfinite(number):
            raise ToolkitError(f"{label} must be a finite number")
        return number
    if kind == "boolean":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("true", "1", "yes", "on"):
            return True
        if isinstance(value, str) and value.strip().lower() in ("false", "0", "no", "off", ""):
            return False
        raise ToolkitError(f"{label} must be true or false")
    if kind == "json":
        if isinstance(value, str):
            try:
                return json.loads(value)
            except (ValueError, RecursionError):
                raise ToolkitError(f"{label} must be valid JSON") from None
        return value
    if kind == "headers":
        if isinstance(value, str):
            return _parse_header_text(value)
        if isinstance(value, Mapping):
            return [[str(k), str(v)] for k, v in value.items()]
        if isinstance(value, (list, tuple)):
            pairs = []
            for item in value:
                if not (isinstance(item, (list, tuple)) and len(item) == 2):
                    raise ToolkitError(f"{label} must be an object or a list of [name, value] pairs")
                pairs.append([str(item[0]), str(item[1])])
            return pairs
        raise ToolkitError(f"{label} must be an object, a list of pairs or header text")
    if kind == "list":
        if isinstance(value, str):
            items = [line.strip() for line in value.replace("\r\n", "\n").split("\n") if line.strip()]
        elif isinstance(value, (list, tuple)):
            items = []
            for item in value:
                if isinstance(item, bool) or not isinstance(item, (str, int, float)):
                    raise ToolkitError(f"{label} must be a list of strings")
                items.append(str(item))
        else:
            raise ToolkitError(f"{label} must be a list of strings")
        if len(items) > MAX_LIST_ITEMS:
            raise ToolkitError(f"{label} has too many items (limit {MAX_LIST_ITEMS})", "too_large")
        return items
    raise ToolkitError(f"{label}: unsupported type")  # pragma: no cover


def _input_size(value: Any, _depth: int = 0) -> int:
    if _depth > _MAX_DEPTH:
        raise ToolkitError("input is nested too deeply", "too_large")
    if isinstance(value, str):
        return len(value)
    if isinstance(value, Mapping):
        return sum(len(str(k)) + _input_size(v, _depth + 1) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return sum(_input_size(v, _depth + 1) for v in value)
    return 8


def validate_params(op: Operation, params: Any) -> Dict[str, Any]:
    """Check and normalise ``params`` for ``op``.  Raises ``ToolkitError``."""
    if params is None:
        params = {}
    if not isinstance(params, Mapping):
        raise ToolkitError("params must be an object")
    known = {p.name: p for p in op.params}
    unknown = sorted(str(k) for k in params if k not in known)
    if unknown:
        raise ToolkitError("unknown parameter(s): " + ", ".join(unknown[:10]), "unknown_parameter")
    if _input_size(params) > MAX_INPUT_CHARS:
        raise ToolkitError(f"input is too large (limit {MAX_INPUT_CHARS} characters)", "too_large")
    clean: Dict[str, Any] = {}
    for param in op.params:
        if param.name in params and params[param.name] is not None:
            clean[param.name] = _coerce(param, params[param.name])
        elif param.required:
            raise ToolkitError(f"missing required parameter: {param.name}", "missing_parameter")
        else:
            clean[param.name] = param.default
    return clean


# --------------------------------------------------------------------------- running

def _clip_message(text: Any, limit: int = 300) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit] + "…"


def _error(op_id: Any, code: str, message: str) -> Dict[str, Any]:
    return {"ok": False, "operation": op_id if isinstance(op_id, str) else None,
            "error": {"code": code, "message": _clip_message(message)}}


def run_operation(op_id: str, params: Any = None, *, context: Optional[OpContext] = None,
                  clock: Callable[[], float] = time.perf_counter) -> Dict[str, Any]:
    """Run one offline operation and return a JSON-safe envelope.  Never raises."""
    op = get_operation(op_id)
    if op is None:
        return _error(op_id, "unknown_operation", "unknown operation")
    try:
        clean = validate_params(op, params)
    except ToolkitError as exc:
        return _error(op.id, exc.code, str(exc))
    ctx = context if isinstance(context, OpContext) else OpContext()
    started = clock()
    try:
        raw = op.run(clean, ctx)
    except ToolkitError as exc:
        return _error(op.id, exc.code, str(exc))
    except (ValueError, TypeError, KeyError, IndexError, UnicodeError, ArithmeticError) as exc:
        # The module rejected the input (parse error, bad shape).  Its message is
        # written for the user; anything else stays generic.
        return _error(op.id, "invalid_input", f"{type(exc).__name__}: {exc}")
    except RecursionError:
        return _error(op.id, "too_large", "input is nested too deeply")
    except MemoryError:
        return _error(op.id, "too_large", "input is too large to process")
    except Exception as exc:  # a bug in an operation must not take the caller down
        return _error(op.id, "operation_failed", f"the operation failed ({type(exc).__name__})")
    elapsed_ms = int(max(0.0, clock() - started) * 1000)
    try:
        result = to_jsonable(raw)
        encoded = json.dumps(result, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return _error(op.id, "operation_failed", "the operation returned a value that is not JSON-safe")
    envelope: Dict[str, Any] = {"ok": True, "operation": op.id, "returns": op.returns,
                                "elapsed_ms": elapsed_ms}
    if len(encoded) > MAX_OUTPUT_CHARS:
        envelope["truncated"] = True
        envelope["result"] = {"note": "result was larger than the output limit and was cut",
                              "limit_chars": MAX_OUTPUT_CHARS,
                              "preview": encoded[:20_000]}
    else:
        envelope["result"] = result
    return envelope
