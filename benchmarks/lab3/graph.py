"""Just enough GraphQL: queries, mutations, aliases, arguments, variables, fragments, @include/@skip and the whole introspection schema."""
from __future__ import annotations

import json, re

LEXER = re.compile(r'[\s,\ufeff]+|#[^\n]*|(?P<str>"""(?:.|\n)*?"""|"(?:\\.|[^"\\\n])*")|(?P<num>-?\d+(?:\.\d+)?)|(?P<name>[A-Za-z_]\w*)|(?P<sign>\.\.\.|[!$()\[\]{}:=@|])')
SCALARS = ("ID", "String", "Int", "Float", "Boolean")


class Trouble(Exception):
    """A request error; `gone` means that the whole answer has no data."""


class Reader:
    def __init__(self, source: str):
        self.items, at = [], 0
        while at < len(source):
            m = LEXER.match(source, at)
            if not m: raise Trouble(f"Syntax Error: Unexpected character: {source[at]!r}.")
            at = m.end()
            if m.lastgroup: self.items.append((m.lastgroup, m[0]))
        self.items.append(("end", "<EOF>"))

    def next(self, want=None):
        kind, value = self.items.pop(0)
        if want and want not in (kind, value): raise Trouble(f"Syntax Error: Expected {want}, found {value}.")
        return value

    def eat(self, value) -> bool:
        if self.items[0][1] != value: return False
        self.items.pop(0); return True

    def document(self):
        operations, fragments = [], {}
        while self.items[0][0] != "end":
            word = self.items[0][1]
            if word == "{": operations.append({"kind": "query", "name": None, "defaults": {}, "pick": self.selection()}); continue
            self.next("name")
            if word == "fragment":
                name = self.next("name"); self.next("on"); on = self.next("name"); fragments[name] = (on, self.selection()); continue
            if word not in ("query", "mutation"): raise Trouble(f"Syntax Error: Unexpected Name \"{word}\".")
            name = self.next("name") if self.items[0][0] == "name" else None; defaults = {}
            if self.eat("("):
                while not self.eat(")"):
                    self.next("$"); var = self.next("name"); self.next(":"); self.type(); defaults[var] = self.value() if self.eat("=") else None
            operations.append({"kind": word, "name": name, "defaults": defaults, "pick": self.selection()})
        if not operations: raise Trouble("Syntax Error: Unexpected <EOF>.")
        return operations, fragments

    def type(self):
        if self.eat("["): self.type(); self.next("]")
        else: self.next("name")
        self.eat("!")

    def value(self):
        kind, v = self.items.pop(0)
        if kind == "str": return v.strip('"') if v.startswith('"""') else json.loads(v)
        if kind == "num": return float(v) if "." in v else int(v)
        if kind == "name": return {"true": True, "false": False, "null": None}.get(v, v)
        if v == "$": return ("$", self.next("name"))
        if v == "[":
            out = []
            while not self.eat("]"): out.append(self.value())
            return out
        if v == "{":
            out = {}
            while not self.eat("}"): k = self.next("name"); self.next(":"); out[k] = self.value()
            return out
        raise Trouble(f"Syntax Error: Unexpected {v}.")

    def selection(self):
        out = []; self.next("{")
        while not self.eat("}"):
            if self.eat("..."):
                if self.items[0][1] in ("on", "{", "@"):
                    on = self.next() and self.next("name") if self.items[0][1] == "on" else None; rules = self.rules(); out.append(("inline", on, self.selection(), rules))
                else: name = self.next("name"); out.append(("spread", name, None, self.rules()))
                continue
            alias = name = self.next("name")
            if self.eat(":"): name = self.next("name")
            arguments = {}
            if self.eat("("):
                while not self.eat(")"): k = self.next("name"); self.next(":"); arguments[k] = self.value()
            rules = self.rules()
            out.append(("field", alias, name, arguments, rules, self.selection() if self.items[0][1] == "{" else None))
        if not out: raise Trouble("Syntax Error: Expected Name, found }.")
        return out

    def rules(self):
        out = []
        while self.eat("@"):
            name, arguments = self.next("name"), {}
            if self.eat("("):
                while not self.eat(")"): k = self.next("name"); self.next(":"); arguments[k] = self.value()
            out.append((name, arguments))
        return out


class Schema:
    """types = {"Query": {"campaign": ("Campaign", {"id": "ID!"})}, ...}; resolvers = {("Query", "campaign"): f(context, **arguments)}."""
    def __init__(self, types, resolvers, introspection=True):
        self.types, self.resolvers, self.open = types, resolvers, introspection

    def run(self, source, variables, context, operation=None) -> dict:
        try:
            operations, fragments = Reader(str(source)).document()
            chosen = next((o for o in operations if not operation or o["name"] == operation), None)
            if not chosen: raise Trouble(f"Unknown operation named \"{operation}\".")
            root = {"query": "Query", "mutation": "Mutation"}[chosen["kind"]]
            self.check(root, chosen["pick"], fragments, 0)
        except Trouble as e: return {"errors": [{"message": str(e)}]}
        errors: list = []
        known = {**chosen["defaults"], **(variables if isinstance(variables, dict) else {})}
        out = self.pick(root, {}, chosen["pick"], fragments, known, context, errors, [])
        return {"data": out, **({"errors": errors} if errors else {})}

    def check(self, kind, pick, fragments, depth):
        if depth > 14: raise Trouble("Query is too deep.")
        for item in pick:
            if item[0] == "spread":
                if item[1] not in fragments: raise Trouble(f"Unknown fragment \"{item[1]}\".")
                on, inner = fragments[item[1]]; self.check(on, inner, fragments, depth + 1)
            elif item[0] == "inline": self.check(item[1] or kind, item[2], fragments, depth)
            else:
                _, _, name, arguments, _, inner = item
                if name == "__typename": continue
                if name in ("__schema", "__type") and kind == "Query":
                    if not self.open: raise Trouble("GraphQL introspection is not allowed, but the query contained __schema or __type.")
                    continue
                if kind not in self.types or name not in self.types[kind]: raise Trouble(f"Cannot query field \"{name}\" on type \"{kind}\".")
                target, allowed = self.types[kind][name]
                for a in arguments:
                    if a not in allowed: raise Trouble(f"Unknown argument \"{a}\" on field \"{kind}.{name}\".")
                for a, t in allowed.items():
                    if t.endswith("!") and a not in arguments: raise Trouble(f"Field \"{name}\" argument \"{a}\" of type \"{t}\" is required, but it was not provided.")
                base = target.strip("[]!")
                if base in self.types and not inner: raise Trouble(f"Field \"{name}\" of type \"{target}\" must have a selection of subfields.")
                if base not in self.types and inner: raise Trouble(f"Field \"{name}\" must not have a selection since type \"{target}\" has no subfields.")
                if inner: self.check(base, inner, fragments, depth + 1)

    def pick(self, kind, source, pick, fragments, known, context, errors, path):
        out = {}
        fill = lambda v: known.get(v[1]) if isinstance(v, tuple) else [fill(x) for x in v] if isinstance(v, list) else {k: fill(x) for k, x in v.items()} if isinstance(v, dict) else v
        for item in pick:
            rules = item[4] if item[0] == "field" else item[3]
            if any(bool(fill(a.get("if"))) != (n == "include") for n, a in rules if n in ("include", "skip")): continue
            if item[0] != "field":
                on, inner = fragments[item[1]] if item[0] == "spread" else (item[1], item[2])
                if on in (None, kind): out.update(self.pick(kind, source, inner, fragments, known, context, errors, path))
                continue
            _, alias, name, arguments, _, inner = item; arguments = {k: fill(v) for k, v in arguments.items()}
            if name == "__typename": out[alias] = kind; continue
            if name in ("__schema", "__type") and kind == "Query":
                full = self.describe(); out[alias] = trim(full if name == "__schema" else next((t for t in full["types"] if t["name"] == arguments.get("name")), None), inner, fragments); continue
            target = self.types[kind][name][0]; f = self.resolvers.get((kind, name))
            try: value = f(context, **arguments) if f else source.get(name)
            except Trouble as e: errors.append({"message": str(e), "path": path + [alias]}); value = None
            except Exception: errors.append({"message": "Internal server error", "path": path + [alias]}); value = None
            base = target.strip("[]!")
            go = lambda v, p: self.pick(base, v, inner, fragments, known, context, errors, p) if inner and isinstance(v, dict) else v
            out[alias] = [go(v, path + [alias, i]) for i, v in enumerate(value)] if isinstance(value, list) else go(value, path + [alias])
        return out

    def describe(self) -> dict:
        objects = set(self.types)

        def ref(t):
            if t.endswith("!"): return {"kind": "NON_NULL", "name": None, "ofType": ref(t[:-1])}
            if t.startswith("["): return {"kind": "LIST", "name": None, "ofType": ref(t[1:-1])}
            return {"kind": "OBJECT" if t in objects else "SCALAR", "name": t, "ofType": None}
        blank = {"description": None, "fields": None, "inputFields": None, "interfaces": None, "enumValues": None, "possibleTypes": None}
        types = [{**blank, "kind": "OBJECT", "name": n, "interfaces": [], "fields": [{"name": f, "description": None, "isDeprecated": False, "deprecationReason": None, "type": ref(t),
                  "args": [{"name": a, "description": None, "type": ref(x), "defaultValue": None} for a, x in args.items()]} for f, (t, args) in fields.items()]} for n, fields in self.types.items()]
        types += [{**blank, "kind": "SCALAR", "name": n} for n in SCALARS]
        return {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"} if "Mutation" in objects else None, "subscriptionType": None, "types": types, "directives": []}


def trim(value, pick, fragments):
    """Only the asked parts of the introspection answer."""
    if isinstance(value, list): return [trim(v, pick, fragments) for v in value]
    if not isinstance(value, dict) or not pick: return value
    out = {}
    for item in pick:
        if item[0] == "field": out[item[1]] = trim(value.get(item[2]), item[5], fragments)
        else: out.update(trim(value, fragments[item[1]][1] if item[0] == "spread" else item[2], fragments))
    return out
