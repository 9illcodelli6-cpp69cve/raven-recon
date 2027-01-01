"""Checks tool arguments against the few JSON Schema words the tool list uses. An unknown word is an error of ours."""
from __future__ import annotations

import math
from typing import Any

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}
_WORDS = {"type", "properties", "required", "additionalProperties", "items", "enum", "minimum", "maximum", "minItems", "maxItems",
          "minLength", "maxLength", "description"}


def validate(value: Any, schema: dict, where: str = "arguments") -> str:
    """What is wrong, or ``""``. Names of unknown keys are not repeated: they are the caller's text."""
    if set(schema) - _WORDS:
        raise ValueError("unsupported schema word")
    kind = schema.get("type")
    if kind and (not isinstance(value, _TYPES[kind]) or isinstance(value, bool) != (kind == "boolean")):
        return f"{where} must be of type {kind}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{where} must be one of {', '.join(map(str, schema['enum']))}"
    if kind in ("integer", "number"):
        if not math.isfinite(value) or not schema.get("minimum", value) <= value <= schema.get("maximum", value):
            return f"{where} must be between {schema.get('minimum', 'any')} and {schema.get('maximum', 'any')}"
    size = len(value) if kind in ("string", "array") else 0
    low, high = ("minLength", "maxLength") if kind == "string" else ("minItems", "maxItems")
    if kind in ("string", "array") and not schema.get(low, 0) <= size <= schema.get(high, size):
        return f"{where} must have {schema.get(low, 0)} to {schema.get(high, 'any')} {'characters' if kind == 'string' else 'entries'}"
    if kind == "array" and "items" in schema:
        for i, item in enumerate(value):
            if why := validate(item, schema["items"], f"{where}[{i}]"):
                return why
    if kind == "object":
        known, extra = schema.get("properties", {}), schema.get("additionalProperties", True)
        for name in schema.get("required", ()):
            if name not in value:
                return f"{where}: {name} is required"
        for name, item in value.items():
            if name in known:
                why = validate(item, known[name], name)
            elif extra is False:
                why = f"{where}: unknown key. It takes " + (", ".join(known) or "nothing")
            else:
                why = validate(item, extra, f"a value of {where}") if isinstance(extra, dict) else ""
            if why:
                return why
    return ""
