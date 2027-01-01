"""Mass-assignment hints: request bodies that go into a model as a whole, and what the model would take.

Two offline comparisons. In source: the handler hands the whole body to ``create``, ``update``, ``fill`` ... and the
model, when it is in the tree, has fields such as ``role`` or ``owner_id``. In an OpenAPI document: fields that a
response shows, or a schema marks read-only, and the request body of the same resource does not offer. Both only name
fields worth trying with your own account; neither shows that the server takes them.
"""
from __future__ import annotations

import re
from collections import defaultdict

from ...analyzers.mass_assignment import classify_field
from .model import ANY, Result

_KINDS = ("privilege", "ownership", "state", "money")
_WRITES = frozenset(("POST", "PUT", "PATCH", ANY))
_SINKS = frozenset("""create insert insertone insertmany update updateone updatemany findbyidandupdate findoneandupdate findoneandreplace replaceone assign merge build bulkcreate upsert fill forcefill forcecreate
    updateorcreate firstorcreate insertgetid save add set patch update_or_create get_or_create bulk_create from_dict populate_obj extend defaultsdeep""".split())
_PLAIN = frozenset("Map Set Date Error Array Object Response URL FormData JSON Promise cache redis session headers logger res".split())
_VALID = re.compile(r"valid|schema|celebrate|\bjoi\b|\bzod\b|sanitiz|whitelist|permit", re.I)
MAX_BODY = 4000


def privileged(names) -> list:
    """Names that say who may do what, in the order of interest."""
    rows = [(n, classify_field(str(n)[:120])) for n in dict.fromkeys(names) if str(n).strip(".")]
    rows = [(n, c.review_class) for n, c in rows if c.review_class in _KINDS and not c.sensitive_name]
    return [n for n, _ in sorted(rows, key=lambda r: _KINDS.index(r[1]))][:20]


class Models:
    """Field names of a model class, read where it is declared."""

    def __init__(self, tree):
        self.tree = tree
        self.known: dict = {}

    def fields(self, name: str, lang: str) -> tuple:
        """``(field names or None, "file:line", note)``; the note says how the model treats unknown or listed fields."""
        name = name.rpartition(".")[2].rpartition("\\")[2]
        if not re.fullmatch(r"\w{2,80}", name):
            return None, "", ""
        if (name, lang) not in self.known:
            self.known[name, lang] = (None, "", "")
            got = getattr(self, "_" + lang, lambda n: None)(name)
            if got:
                self.known[name, lang] = got
        return self.known[name, lang]

    def _class(self, name: str, lang: str, pattern: str):
        for s in self.tree.find(lang, pattern.replace("NAME", name)):
            for i in range(s.n):
                if s.t[i] in ("class", "struct", "type") and s.t[i + 1] == name:
                    return s, i
        return None, -1

    def _js(self, name: str):
        for s in self.tree.find("js", rf"\bmodel(?:<[^>\n]{{1,80}}>)?\(\s{{0,9}}[\"'`]{name}[\"'`]|\bdefine\(\s{{0,9}}[\"'`]{name}s?[\"'`]"):
            at = next((i for i in range(s.n) if s.t[i] in ("Schema", "define") and "(" in s.t[i + 1:i + 8] and any(s.t[x] == "{" for x in range(i + 1, i + 12))), -1)
            if at > 0:
                brace = next((x for x in range(at, at + 13) if s.t[x] == "{" and s.m[x] > x and s.t[x - 1] in ("(", ",")), -1)
                if brace < 0:
                    continue
                strict = not re.search(r"strict\s{0,5}:\s{0,5}false", s.text)
                return [s.t[a] for a, _ in s.args(brace) if s.t[a + 1] == ":"], f"{s.name}:{s.line(at)}", "" if strict else "strict: false keeps unknown fields"
        s, i = self._class(name, "js", r"@Entity\b[\s\S]{0,2000}\bclass NAME\b")
        if s:
            brace = next((x for x in range(i, i + 60) if s.t[x] == "{"), -1)
            out = [s.t[x] for x in range(brace + 1, s.end(brace)) if s.up[x] == brace and s.k[x] == "i" and s.t[x + 1] in (":", "!", "?")] if brace > 0 else []
            return out, f"{s.name}:{s.line(i)}", ""
        return None

    def _py(self, name: str):
        s, i = self._class(name, "py", r"(?m)^class NAME\(")
        if not s:
            return None
        out = []
        end = next((x for x in range(i + 2, s.n) if s.first[x] and s.col(x) <= s.col(i)), s.n)
        for x in range(i, end):
            if s.first[x] and s.k[x] == "i" and (s.t[x + 1] == "=" and any(w in s.t[x + 2:x + 7] for w in ("Column", "mapped_column", "models", "relationship", "Field", "fields")) or s.t[x + 1] == ":"):
                out.append(s.t[x])
        return out, f"{s.name}:{s.line(i)}", ""

    def _php(self, name: str):
        s, i = self._class(name, "php", r"\bclass NAME\b")
        if not s:
            return None
        listed = guarded = None
        for x in range(i, s.n):
            if s.t[x] in ("$fillable", "$guarded") and s.t[x + 1] == "=" and s.t[x + 2] in ("[", "array"):
                row = [s.t[y] for y in range(x + 2, s.end(x + 2 + (s.t[x + 2] == "array"))) if s.k[y] == "s"]
                listed, guarded = (row if s.t[x] == "$fillable" else listed), (row if s.t[x] == "$guarded" else guarded)
        if listed is None and guarded is None:
            return [], f"{s.name}:{s.line(i)}", "closed"     # Eloquent takes nothing without $fillable
        return listed or [], f"{s.name}:{s.line(i)}", "$guarded = [] takes every column" if guarded == [] else "only $fillable is taken" if listed is not None else ""

    def _go(self, name: str):
        for s in self.tree.find("go", rf"\btype\s{{1,9}}{name}\s{{1,9}}struct\b"):
            for i in range(s.n):
                if s.t[i] == name and s.t[i + 1] == "struct" and s.t[i + 2] == "{":
                    out = []
                    for x in range(i + 3, s.end(i + 2)):
                        if s.first[x] and s.k[x] == "i" and s.up[x] == i + 2:
                            tag = next((s.t[y] for y in range(x, min(x + 12, s.end(i + 2))) if s.k[y] == "s" and (y == x or not s.first[y])), "")
                            m = re.search(r"json:\"([^\",]*)", tag)
                            if not (m and m[1] == "-") and s.t[x][:1].isupper():
                                out.append(m[1] if m and m[1] else s.t[x])
                    return out, f"{s.name}:{s.line(i)}", ""
        return None

    def _java(self, name: str):
        s, i = self._class(name, "java", r"@(?:Entity|Document|Table)\b[\s\S]{0,3000}\bclass NAME\b")
        if not s:
            return None
        brace = next((x for x in range(i, min(i + 80, s.n)) if s.t[x] in ("{", "(")), -1)
        out = [s.t[x - 1] for x in range(brace + 1, s.end(brace)) if s.t[x] in (";", "=") and s.k[x - 1] == "i" and s.up[x] == brace and s.k[x - 2] == "i"] if brace > 0 and s.t[brace] == "{" else \
            [s.t[b - 1] if s.t[a + 1] != ":" else s.t[a] for a, b in s.args(brace)] if brace > 0 else []
        return out, f"{s.name}:{s.line(i)}", "entity"


def _whole(s, a: int, b: int) -> set:
    """Variables that hold the whole request body."""
    out: set = set()
    for i in range(a, b):
        if s.t[i] == "=" and s.k[i - 1] == "i" and is_body(s, i + 1 + (s.t[i + 1] == "await"), b):
            out.add(s.t[i - 1])
    return out


def is_body(s, i: int, b: int) -> int:
    """Index after an expression that is the complete request body, else 0."""
    t = s.t
    name, j = s.dotted(i)
    low = name.replace("$", "")
    if s.lang == "js":
        if low in ("req.body", "request.body", "ctx.request.body", "c.req.body") and t[j] not in (".", "[", "?."):
            return j
        if low in ("req.json", "request.json", "c.req.json") and t[j] == "(":
            return s.end(j) + 1
    elif s.lang == "py":
        if low in ("request.json", "request.data", "request.POST", "request.form", "self.request.data") and t[j] not in (".", "["):
            return j
        if low in ("request.get_json", "request.json", "request.form.to_dict", "request.POST.dict") and t[j] == "(":
            return s.end(j) + 1
    elif s.lang == "php":
        if low in ("request.all", "request.input", "request.post", "request.json") and t[j] == "(" and s.end(j) == j + 1:
            return j + 2
        if t[i] == "request" and t[i + 1] == "(" and t[i + 3:i + 6] == ["->", "all", "("]:
            return i + 7
        if t[i] == "$_POST" and t[i + 1] != "[":
            return i + 1
    return 0


def binding(s, a: int, b: int):
    """``(token of the sink call, model name)`` where the whole body goes into a model, or None."""
    t, k = s.t, s.k
    b = min(b, a + MAX_BODY)
    held = _whole(s, a, b)
    for i in range(a, b):
        if k[i] != "i" or not (t[i] in held and t[i - 1] not in (".", "->") and t[i + 1] in (")", ",", "}", "]") or is_body(s, i, b)):
            continue
        j, hops = s.up[i], 0
        while j > a and hops < 5:
            if t[j] == "(" and k[j - 1] == "i":
                name, first = s.before(j - 1)
                made = t[first - 1] == "new" or s.lang == "py" and t[i - 1] == "*" and t[i - 2] == "*" and name.rpartition(".")[2][:1].isupper()
                last = name.rpartition(".")[2].replace("_", "").lower()
                owner = name.rpartition(".")[0].rpartition(".")[2] if "." in name else ""
                if made and name not in _PLAIN:
                    return j - 1, name
                if name == "Object.assign":          # Object.assign(user, req.body)
                    target = (s.args(j) or [(i, i + 1)])[0]
                    owner = t[target[0]] if target[1] - target[0] == 1 and target[0] != i else "res"
                if (last in _SINKS or name.rpartition(".")[2] in _SINKS) and owner not in _PLAIN and (owner or s.lang == "php"):
                    parts = name.split(".")
                    model = next((p for p in parts if p[:1].isupper() and p != "Object"), "") or owner
                    return j - 1, model.lstrip("$")
                if s.lang != "py" or last not in ("dict",):
                    break
            j, hops = s.up[j], hops + 1
    if s.lang == "py":                               # for key, value in data.items(): setattr(user, key, value)
        for i in range(a, b):
            if t[i] == "setattr" and t[i + 1] == "(" and len(s.args(i + 1)) == 3 and k[s.args(i + 1)[1][0]] == "i":
                line = next((x for x in range(i, a - 1, -1) if t[x] == "for" and s.first[x]), -1)
                if line > 0 and any(t[x] in held or t[x] == "request" and t[x + 2] in ("json", "data", "form", "POST", "get_json") for x in range(line, i) if k[x] == "i"):
                    return i, t[i + 2]
    return None


def _go(s, a: int, b: int):
    """``c.BindJSON(&user)`` into a model that the same handler stores: ``(token, type name)``."""
    t = s.t
    for i in range(a, min(b, a + MAX_BODY)):
        if t[i] in ("BindJSON", "ShouldBindJSON", "ShouldBind", "Bind", "BodyParser", "Decode", "Unmarshal") and t[i + 1] == "(" and s.args(i + 1):
            x = s.args(i + 1)[-1][0]
            name = t[x + (t[x] == "&")]
            kind = next((s.dotted(y + 1)[0] for y in range(a, i) if t[y] == name and t[y - 1] == "var"), "") or \
                next((s.dotted(y + 2 + (t[y + 2] == "&"))[0] for y in range(a, i) if t[y] == name and t[y + 1] == ":=" and t[s.dotted(y + 2 + (t[y + 2] == "&"))[1]] == "{"), "")
            stored = any(t[p + (t[p] == "&")] == name and q - p <= 2 for y in range(i, min(b, a + MAX_BODY)) if t[y + 1] == "(" and t[y] in ("Save", "Create", "Updates", "Insert", "InsertOne", "Update", "FirstOrCreate")
                         for p, q in s.args(y + 1))
            if kind and stored:
                return i, kind
    return None


def _rails(s, a: int, b: int):
    """``params.require(:user).permit!`` and permit lists with a privileged name."""
    for i in range(a, min(b, a + MAX_BODY)):
        if s.t[i] == "permit!" and s.t[i - 1] == ".":
            return i, [], "permit! takes every attribute"
        if s.t[i] == "permit" and s.t[i + 1] == "(":
            got = privileged([s.t[x] for x in range(i + 2, s.end(i + 1)) if s.k[x] == "y" or s.k[x] == "i" and s.t[x + 1] == ":"])
            if got:
                return i, got, "the permit list names it"
    return None


def apply(tree, res: Result) -> None:
    """Set ``binds`` on the routes whose body goes into a model, and add a lead for each such place."""
    models = Models(tree)
    serializers = _serializers(tree, models)
    seen: dict = {}
    for r in res.routes:
        if r.method not in _WRITES or r.action and r.framework == "wordpress":
            continue
        if r.body:
            s, a, b = r.body
            key = (s.name, a)
            if key not in seen:
                seen[key] = _look(s, a, b, r, models)
            r.binds = seen[key]
        if r.binds is None and r.framework == "django" and r.handler.partition(".")[0] in serializers:
            r.binds = serializers[r.handler.partition(".")[0]]
        typed = [p["name"] for p in r.params if p["in"] == "body"] if r.model or r.framework == "fastapi" else []
        named = [n for n in privileged(typed) if classify_field(n).review_class == "privilege"]
        if r.binds is None and named and not any(g.kind == "role" for g in r.guards):
            r.binds = {"how": f"the request type {r.model or 'of the handler'} declares it", "at": f"{r.file}:{r.line}", "model": r.model, "fields": named, "declared": True}
    told: set = set()
    for r in res.routes:
        if not r.binds or r.binds["at"] in told:
            continue
        told.add(r.binds["at"])
        file, _, line = r.binds["at"].rpartition(":")
        strong = bool(r.binds["fields"] or r.binds.get("note")) and not r.binds.get("validated_by") and not r.binds.get("declared")
        names = ", ".join(r.binds["fields"][:8])
        text = f"{r.method} {r.path} -> {r.handler or '?'}: {r.binds['how']}"
        text += f"; {r.binds['note']}" if r.binds.get("note") else ""
        text += f"; fields of {r.binds['model'] or 'the model'}{' (' + r.binds['model_at'] + ')' if r.binds.get('model_at') else ''} worth trying with your own account: {names}" if names else "; the fields of the model were not found in the tree"
        text += f". It passes {r.binds['validated_by']} first, which may drop them" if r.binds.get("validated_by") else ""
        res.lead_at("mass_assignment", "low" if strong else "info", "Request body declares a privileged field" if r.binds.get("declared") else "Request body goes into the model as a whole", text, file, int(line), f"{r.method} {r.path}")


def _look(s, a: int, b: int, r, models: Models):
    valid = next((g.name for g in r.guards if _VALID.search(g.name)), "")
    if s.lang == "rb":
        got = _rails(s, a, b)
        return {"how": "params." + (s.raw(got[0], s.end(got[0] + 1) + 1, 100) if s.t[got[0] + 1] == "(" else s.t[got[0]]), "at": f"{s.name}:{s.line(got[0])}", "model": "", "fields": got[1], "note": got[2]} if got else None
    if s.lang == "go":
        got = _go(s, a, b)
    elif s.lang == "java":
        fields, at, note = models.fields(r.model, "java") if r.model else (None, "", "")
        names = privileged(fields or [])
        return {"how": f"the body is read into the entity {r.model}", "at": f"{r.file}:{r.line}", "model": r.model, "model_at": at, "fields": names} if note == "entity" and names else None
    elif s.lang in ("js", "py", "php"):
        got = binding(s, a, b)
    else:
        return None
    if not got:
        return None
    i, model = got
    fields, at, note = models.fields(model[:1].upper() + model[1:], s.lang)
    if note == "closed" or note == "only $fillable is taken" and not privileged(fields):
        return None
    names = privileged(fields or [])
    if fields is not None and not names and not note:
        return None                                  # the model is known and has nothing of interest
    first = s.before(i)[1]
    row = {"how": s.raw(first, s.end(i + 1) + 1, 100), "at": f"{s.name}:{s.line(i)}", "model": model, "model_at": at, "fields": names}
    row.update({k: v for k, v in (("note", note), ("validated_by", valid)) if v})
    return row


def _serializers(tree, models: Models) -> dict:
    """View class -> hint, for DRF views whose serializer writes ``fields = "__all__"``."""
    open_ones: dict = {}
    out: dict = {}
    for s in tree.find("py", r"__all__[\"']"):
        for i in range(s.n):
            if s.t[i] == "fields" and s.first[i] and s.t[i + 1] == "=" and s.t[i + 2] == "__all__":
                head = next((x for x in range(i, -1, -1) if s.t[x] == "class" and s.first[x] and s.t[x + 1] != "Meta"), -1)
                near = range(max(head, 0), min(i + 60, s.n))
                model = next((s.dotted(x + 2)[0].rpartition(".")[2] for x in near if s.t[x] == "model" and s.t[x + 1] == "="), "")
                shut = {s.t[y] for x in near if s.t[x] in ("read_only_fields", "exclude") and s.t[x + 2] in ("[", "(") for y in range(x + 2, s.end(x + 2)) if s.k[y] == "s"}
                if head >= 0:
                    fields, at, _ = models.fields(model, "py") if model else (None, "", "")
                    names = [n for n in privileged(fields or []) if n not in shut]
                    if names:
                        open_ones[s.t[head + 1]] = {"how": f'{s.t[head + 1]} has fields = "__all__"', "at": f"{s.name}:{s.line(i)}", "model": model, "model_at": at, "fields": names}
    for s in tree.find("py", r"\bserializer_class\b") if open_ones else ():
        for i in range(s.n):
            if s.t[i] == "serializer_class" and s.t[i + 1] == "=" and s.t[i + 2] in open_ones:
                head = next((x for x in range(i, -1, -1) if s.t[x] == "class" and s.first[x]), -1)
                if head >= 0:
                    out[s.t[head + 1]] = open_ones[s.t[i + 2]]
    return out


# ── OpenAPI ──────────────────────────────────────────────────────────────────

def _resource(path: str) -> str:
    return "/".join(p for p in path.strip("/").split("/") if not p.startswith("{"))


def spec_gaps(spec) -> dict:
    """``{"PATCH /users/{id}": [fields]}``: privileged fields that the responses of a resource show, or the body schema
    marks read-only, and the documented request body does not offer. ``spec`` is text or a parsed document."""
    from ..tools.apitest import Api, flatten
    api = Api(spec)
    shown: dict = defaultdict(dict)

    def names(schema, depth=0) -> dict:
        """Property name -> schema, through arrays and one wrapper such as ``{"data": {...}}``."""
        flat = flatten(api.ctx, schema) if isinstance(schema, dict) else {}
        if isinstance(flat.get("items"), dict) and depth < 4:
            return names(flat["items"], depth + 1)
        props = flat.get("properties") if isinstance(flat.get("properties"), dict) else {}
        out = dict(props)
        if len(props) <= 3 and depth < 3:
            for value in props.values():
                inner = flatten(api.ctx, value) if isinstance(value, dict) else {}
                if inner.get("properties") or inner.get("items"):
                    out.update(names(inner, depth + 1))
        return out

    for op in api.operations:
        for status in (200, 201):
            shown[_resource(op.path)].update(names(api.response_schema(op, status)[1]))
    out = {}
    for op in api.operations:
        body = op.body_schema
        if op.method not in ("POST", "PUT", "PATCH") or not isinstance(body, dict):
            continue
        offered = names(body)
        hidden = [n for n, p in offered.items() if isinstance(p, dict) and p.get("readOnly") is True]
        gap = privileged([*hidden, *(n for n in shown[_resource(op.path)] if n not in offered)])
        if gap:
            out[f"{op.method} {op.path}"] = gap
    return out
