"""Where a value in Dalvik code comes from, across the methods, fields and Intent extras of one app.

``Dex`` walks every method once. Registers hold a :class:`Tag` with the *origins* of the value: a source
(an Intent, a page in a WebView, a zip entry ...), a parameter, the result of one of the app's own methods, or a field.
:class:`Flow` stores what each method does with them as graph edges, and :meth:`Flow.solve` then follows the edges from
the sources to the sinks. A value that entered a method through a parameter does not leave through its return value into
another caller: results come from a per-method summary of which parameter they depend on.

Still a lead and no proof: branches are read in address order, all instances of a class share their fields, and
reflection, collections and callbacks of libraries are not followed.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, replace
from functools import lru_cache

MAX_EDGES = 1_000_000                 # per package, at most about 700 bytes each
MAX_STATES = 1_000_000                # visited per kind of source
MAX_OVERRIDES = 8                     # implementations tried for a call to an abstract method
FLAT, DOWN, UP = 0, 1, 2
NONE = frozenset()


@dataclass(frozen=True)
class Tag:
    """What is known about a register that holds no constant."""

    origins: frozenset = NONE
    concat: bool = False              # text assembled at run time
    fixed: str = ""                   # bytes equal in every copy of the app: "zero", "table" or "constant"
    mark: str = ""                    # see below


# Marks. An Intent built here: "empty", "implicit", "explicit" or "to:<class>". "type:<class>": a class constant, "class:<class>":
# an object of the app's own class. "host": host part of an address, "canonical": a resolved path, "name-column": index of
# the display name in a Cursor.
ZERO, TABLE, FIXED = Tag(fixed="zero"), Tag(fixed="table"), Tag(fixed="constant")
_BARE = Tag()

# Parameter and field types worth following; numbers and the app's own objects are not.
_TRACKED = frozenset(
    "Ljava/lang/String; Ljava/lang/CharSequence; Ljava/lang/Object; Ljava/lang/StringBuilder; Ljava/net/URL; Ljava/net/URI; "
    "Ljava/io/File; Ljava/nio/file/Path; Ljava/io/Serializable; Ljava/util/zip/ZipEntry; Landroid/net/Uri; Landroid/net/Uri$Builder; "
    "Landroid/content/Intent; Landroid/os/Bundle; Landroid/os/Parcelable; Landroid/webkit/WebResourceRequest;".split())


@lru_cache(maxsize=50_000)
def parameters(desc: str) -> tuple:
    """Type descriptors of a method's parameters."""
    out, at = [], 1
    while at < len(desc) and desc[at] != ")":
        start = at
        while desc[at:at + 1] == "[":
            at += 1
        at = desc.find(";", at) + 1 if desc[at:at + 1] == "L" else at + 1
        if at <= start:
            break
        out.append(desc[start:at])
    return tuple(out)


def outer(name: str) -> str:
    return name.split("$", 1)[0]


# ── what the platform hands to an app, and what library calls do ─────────────

_INCOMING = frozenset({"onNewIntent", "onHandleIntent", "onHandleWork", "onBind", "onRebind", "onStartCommand", "onReceive"})
_PROVIDER = frozenset({"query", "insert", "update", "delete", "openFile", "openAssetFile", "openTypedAssetFile", "call", "bulkInsert"})
_PROVIDER_PARENTS = ("android.content.ContentProvider", "androidx.core.content.FileProvider")


def entry_sources(m, bridge: bool, provider: bool) -> dict:
    """Parameter position (0 is ``this``) -> kind of source, for methods that are called with outside data."""
    types = parameters(m.desc)
    if bridge:
        return {i: "bridge" for i, t in enumerate(types, 1) if t == "Ljava/lang/String;"}
    if m.name in _INCOMING:
        return {i: "incoming" for i, t in enumerate(types, 1) if t == "Landroid/content/Intent;"}
    if m.name == "onActivityResult":
        return {i: "result" for i, t in enumerate(types, 1) if t == "Landroid/content/Intent;"}
    if m.name == "shouldOverrideUrlLoading" and types[:1] == ("Landroid/webkit/WebView;",):
        return {2: "page"}
    if provider and m.name in _PROVIDER:
        return {i: "caller" for i, t in enumerate(types, 1) if t in _TRACKED}
    return {}


def _tag(value) -> Tag:
    return value if type(value) is Tag else _BARE


_EXTRA = {
    "getStringExtra": "string", "getCharSequenceExtra": "string", "getIntExtra": "int", "getLongExtra": "long", "getBooleanExtra": "boolean",
    "getFloatExtra": "float", "getParcelableExtra": "parcelable", "getSerializableExtra": "serializable", "getBundleExtra": "bundle",
    "getStringArrayExtra": "strings", "getStringArrayListExtra": "strings", "getParcelableArrayListExtra": "parcelables",
}
_WHOLE = frozenset({"getData", "getDataString", "getExtras", "getClipData", "getAction"})
_RETARGET = frozenset({"setClass", "setClassName", "setComponent", "setPackage"})
_BUILT = ("empty", "implicit", "explicit", "to:")


def _intent(at, name, desc, values, args, regs):
    flow, m, pc = at
    me = _tag(values[0]) if values else _BARE
    if name == "<init>":
        target = next((v.mark[5:] for v in values if type(v) is Tag and v.mark.startswith("type:")), "")
        if "Ljava/lang/Class;" in desc:
            tag = Tag(mark="to:" + target if target else "explicit")
        elif desc.startswith("(Landroid/content/Intent;"):
            tag = _tag(values[1]) if len(values) > 1 else _BARE
        else:
            tag = Tag(mark="empty" if desc == "()V" else "implicit")
        regs[args[0]] = tag
        return None
    if name == "parseUri":                         # text becomes an Intent
        return _made(at, me.origins)
    if name in _EXTRA or name in _WHOLE:
        if me.mark.startswith(_BUILT):
            return None                            # the app reads back its own Intent
        key = values[1] if len(values) > 1 and type(values[1]) is str else ""
        where = outer(m.cls.name)
        if key:
            flow.extras[where].setdefault(key, _EXTRA.get(name, ""))
        if _EXTRA.get(name) in ("int", "long", "boolean", "float") or name == "getAction":
            return None
        if any(o[0] == "src" and o[1] == "result" for o in me.origins):
            return None                            # the answer of an app that the user chose
        known = me.origins | {("xtra", where, key)} if key else me.origins
        if name == "getParcelableExtra":
            made = _made(at, known)
            return Tag(made.origins | {("src", "nested", m.id, key)})
        return Tag(known | {("src", "intent", m.id, key)})
    if not values:
        return None
    if name in _RETARGET:
        given = values[1:]
        if given[:1] == (0,) or me.origins and name == "setPackage" or any(_tag(v).origins for v in given):
            return me                              # null undoes a choice; a package alone leaves a foreign Intent its component
        target = next((v.mark[5:] for v in given if type(v) is Tag and v.mark.startswith("type:")), "")
        regs[args[0]] = tag = Tag(mark="to:" + target if target and name == "setClass" else "explicit")
        return tag
    if name == "putExtra" and len(values) > 2 and type(values[1]) is str and me.mark.startswith("to:"):
        flow.link(_tag(values[2]).origins, ("xtra", outer(me.mark[3:]), values[1]))
    if me.mark == "empty" and name in ("setAction", "setData", "setDataAndType", "setType"):
        regs[args[0]] = me = replace(me, mark="implicit")
    return me if desc.endswith(")Landroid/content/Intent;") else None


def _made(at, origins) -> Tag:
    """A new Intent whose target is decided by ``origins``."""
    flow, m, pc = at
    node = ("made", m.id, pc)
    return Tag(frozenset((node,))) if flow.link(origins, node, True) else _BARE


_KEEP = frozenset({
    "getString", "getQueryParameter", "toString", "getLastPathSegment", "getPath", "getFragment", "get", "getEncodedQuery", "getQuery",
    "getCharSequence", "decode", "valueOf", "parse", "buildUpon", "build", "trim", "replace", "substring", "toExternalForm", "getUrl",
    "getEncodedPath", "getSchemeSpecificPart", "toLowerCase", "toUpperCase", "getAbsolutePath", "getAbsoluteFile", "toURI", "toURL",
    "toPath", "toFile", "create", "fromFile", "intern", "strip", "removePrefix", "removeSuffix", "replace$default", "appendPath",
    "appendQueryParameter", "appendEncodedPath", "encodedPath", "path", "normalizeScheme", "requireNonNull", "resolve"})
_BUNDLE = {"getString": "string", "getCharSequence": "string", "getInt": "int", "getLong": "long", "getBoolean": "boolean",
           "getParcelable": "parcelable", "getSerializable": "serializable"}
_HOST = frozenset({"getHost", "getAuthority", "getEncodedAuthority"})


def _carry(at, name, desc, values, args, regs):
    """A value taken out of a followed object keeps its origins."""
    me = _tag(values[0]) if values else _BARE
    if not me.origins:
        if name in ("decode", "parse", "resolve") and len(values) > 1 and _tag(values[1]).origins:
            return replace(_tag(values[1]), mark="")
        return None
    if name in _HOST:
        return Tag(me.origins, mark="host")
    key, where = values[-1] if len(values) > 1 and type(values[-1]) is str else "", outer(at[1].cls.name)
    if name == "getQueryParameter" and key:
        at[0].queries[where][key] = None
    elif name in _BUNDLE and key:                  # a Bundle that came with an Intent
        at[0].extras[where].setdefault(key, _BUNDLE[name])
        me = replace(me, origins=me.origins | {("xtra", where, key)})
    if name == "getParcelable":
        made = _made(at, me.origins)
        return Tag(made.origins | {("src", "nested", at[1].id, key)})
    return Tag(me.origins, me.concat) if name in _KEEP else None


def _text(at, name, desc, values, args, regs):
    """java.lang.String and Kotlin's StringsKt, whose static functions take the receiver first."""
    first = values[0] if values else None
    if name == "concat" and len(values) == 2:
        if any(not isinstance(v, str) for v in values):
            return Tag(frozenset().union(*(_tag(v).origins for v in values)), concat=True)
    elif name == "format":
        return Tag(concat=True)
    elif name in ("getBytes", "toCharArray") and isinstance(first, str):
        return FIXED
    elif name in _COMPARE or name.endswith("$default"):
        _compare(at, name.removesuffix("$default"), values)
    return _carry(at, name, desc, values, args, regs)


_COMPARE = frozenset({"equals", "equalsIgnoreCase", "contentEquals", "areEqual", "startsWith", "endsWith", "contains", "matches", "indexOf"})


def _compare(at, name, values, listed=False):
    """Notes checks that make a sink in the same method harmless: an exact host, a resolved path."""
    flow, m, _pc = at
    marks = [_tag(v).mark for v in values[:2]]
    other = next((v for v in values[:2] if type(v) is str), "")
    if "host" in marks:
        exact = name in ("equals", "equalsIgnoreCase", "contentEquals", "areEqual") or name == "endsWith" and other.startswith(".") \
            or listed and name == "contains" and marks[:1] != ["host"]
        flow.check(m, "host" if exact else "loose-host")
    elif marks[:1] == ["canonical"] and name in ("startsWith", "equals"):
        flow.check(m, "path")
    elif other in ("..", "../") and name in ("contains", "indexOf") or other == "/" and name == "contains":
        flow.check(m, "path")


def _member(at, name, desc, values, args, regs):
    """Lists and sets of allowed hosts, ``Intrinsics.areEqual``, ``CollectionsKt.contains``."""
    if name in _COMPARE:
        _compare(at, name, values, True)
    return None


def _builder(at, name, desc, values, args, regs):
    if not values:
        return None
    mine = _tag(values[0])
    if name in ("append", "insert", "<init>") and len(values) > 1:
        added = values[1]
        if name == "append" and not isinstance(added, (str, int)) or type(added) is Tag:
            mine = Tag(mine.origins | _tag(added).origins, concat=True)
            regs[args[0]] = mine
    return mine if mine != _BARE and name != "<init>" else None


def _bytes(at, name, desc, values, args, regs):
    """Copies and decodings of fixed bytes are fixed too."""
    first = values[0] if values else None
    if name in ("copyOf", "copyOfRange", "decode", "clone") and (_tag(first).fixed or name == "decode" and isinstance(first, str)):
        return FIXED
    return None


def _file(at, name, desc, values, args, regs):
    me = _tag(values[0]) if values else _BARE
    if name == "<init>":
        origins = frozenset().union(*(_tag(v).origins for v in values[1:]))
        regs[args[0]] = Tag(origins)
        return None
    if name in ("getCanonicalPath", "getCanonicalFile", "normalize", "toRealPath"):
        return Tag(me.origins, mark="canonical")
    if me.mark == "canonical" and name in ("startsWith", "equals"):
        at[0].check(at[1], "path")
    if name in ("getPath", "toString", "getAbsolutePath") and me.mark == "canonical":
        return me
    return _carry(at, name, desc, values, args, regs)


def _source(kind, *names):
    def effect(at, name, desc, values, args, regs):
        return Tag(frozenset((("src", kind, at[1].id, ""),))) if name in names else None
    return effect


def _cursor(at, name, desc, values, args, regs):
    """The display name that another app's provider gives is a free text, ``../`` included."""
    if name in ("getColumnIndex", "getColumnIndexOrThrow") and values[1:] == ("_display_name",):
        return Tag(mark="name-column")
    if name == "getString" and len(values) > 1 and _tag(values[1]).mark == "name-column":
        return Tag(frozenset((("src", "name", at[1].id, ""),)))
    return None


_EFFECTS = {
    "android.content.Intent": _intent, "android.net.Uri": _carry, "android.os.Bundle": _carry, "android.os.BaseBundle": _carry,
    "android.net.Uri$Builder": _carry, "java.net.URL": _carry, "java.net.URI": _carry, "java.net.URLDecoder": _carry,
    "java.lang.Object": _carry, "java.util.Objects": _carry, "android.webkit.WebResourceRequest": _carry, "java.lang.String": _text,
    "java.lang.StringBuilder": _builder, "java.lang.StringBuffer": _builder, "java.util.Arrays": _bytes, "android.util.Base64": _bytes,
    "java.io.File": _file, "java.nio.file.Path": _file, "android.database.Cursor": _cursor,
    "java.util.zip.ZipEntry": _source("zip", "getName"), "java.util.jar.JarEntry": _source("zip", "getName"),
    "org.apache.commons.compress.archivers.zip.ZipArchiveEntry": _source("zip", "getName"),
    "net.lingala.zip4j.model.FileHeader": _source("zip", "getFileName"),
    "android.os.Environment": _source("external", "getExternalStorageDirectory", "getExternalStoragePublicDirectory"),
    "kotlin.jvm.internal.Intrinsics": _member, "java.util.List": _member, "java.util.Set": _member, "java.util.Collection": _member,
    "java.util.HashSet": _member, "java.util.ArrayList": _member, "java.util.Map": _member,
}
_NAMED = {                            # by name on any class: the receiver is usually the app's own subclass
    ("getIntent", ")Landroid/content/Intent;"): _source("incoming", "getIntent"),
    ("getExternalFilesDir", ")Ljava/io/File;"): _source("external", "getExternalFilesDir"),
    ("getExternalCacheDir", ")Ljava/io/File;"): _source("external", "getExternalCacheDir"),
}


def effect_of(cls: str, name: str, desc: str):
    """What a library call does to its result, or ``None``."""
    found = _EFFECTS.get(cls)
    if found is None and name.startswith("get"):
        found = _NAMED.get((name, desc[desc.rfind(")"):]))
    if found is None and cls.startswith("kotlin."):
        found = _text if cls.startswith("kotlin.text.StringsKt") else _member if cls.startswith("kotlin.collections.") else None
    return found


# ── the graph ────────────────────────────────────────────────────────────────

@dataclass
class Sink:
    kind: str
    cls: str
    method: str
    desc: str
    info: dict
    made_only: bool = False           # counts only when the attacker decides what the Intent is


@dataclass
class Hit:
    """One way from a source to a sink."""

    source: str                       # kind of source
    cls: str                          # class the source was read in
    label: str                        # name of the extra, if known
    path: tuple                       # "class.method" steps, the sink last
    checks: frozenset                 # checks seen in the methods on the way


class Flow:
    def __init__(self, own=lambda cls: True, providers=()):
        self.own, self.providers = own, frozenset(providers)
        self._ids: dict = {}
        self.methods: list = []                          # id -> (class, name, descriptor)
        self.code: set = set()                           # ids of methods whose body was read
        self.supers: dict = {}                           # class -> (super class, interfaces)
        self.extras: dict = defaultdict(dict)            # outer class -> {extra: type}
        self.queries: dict = defaultdict(dict)           # outer class -> {query parameter: None}
        self.checks: dict = defaultdict(set)
        self.sinks: list = []
        self._fwd: dict = defaultdict(list)
        self._back: dict = defaultdict(set)              # node -> {(origin, made)}, within one method
        self._rets: dict = defaultdict(set)
        self._sites: dict = defaultdict(list)            # callee -> [(result node, caller, argument origins)]
        self._tests: dict = defaultdict(set)             # method -> own boolean methods it gives a followed value
        self._left = MAX_EDGES

    @property
    def full(self) -> bool:
        return self._left <= 0

    def ident(self, cls: str, name: str, desc: str) -> int:
        key = (cls, name, desc)
        found = self._ids.get(key)
        if found is None:
            found = self._ids[key] = len(self.methods)
            self.methods.append(key)
        return found

    # called while the code is read
    def enter(self, m, bridge: bool) -> dict:
        """Word offset in the parameter registers -> tag."""
        m.id = self.ident(m.cls.name, m.name, m.desc)
        self.code.add(m.id)
        provider = m.cls.super_name in _PROVIDER_PARENTS or m.cls.name in self.providers
        sources, out, at = entry_sources(m, bridge, provider), {}, 0
        if not m.static:
            out[0], at = Tag(mark="class:" + m.cls.name), 1
        for i, kind in enumerate(parameters(m.desc), 0 if m.static else 1):
            if kind in _TRACKED:
                node = ("par", m.id, i)
                out[at] = Tag(frozenset((("src", sources[i], m.id, ""),) if i in sources else (node,)))
            at += 2 if kind in "JD" else 1
        return out

    def link(self, origins, node, made: bool = False) -> bool:
        if not origins or self._left <= 0:
            return False
        for o in origins:
            self._fwd[o].append((node, made, FLAT))
            if node[0] == "made":
                self._back[node].add((o, made))
        self._left -= len(origins)
        return True

    def call(self, m, pc: int, callee: int, desc: str, values: tuple):
        """A call to one of the app's own methods; the tag of its result."""
        args = tuple(v.origins if type(v) is Tag else NONE for v in values)
        given, returned = any(args), desc[desc.rfind(")") + 1:]
        if given and returned == "Z":
            self._tests[m.id].add(callee)
        if self._left <= 0 or not given and returned not in _TRACKED:
            return None
        self._left -= 1 + sum(map(len, args))
        site = ("site", m.id, pc) if returned in _TRACKED else None
        self._sites[callee].append((site, m.id, args if given else ()))
        return Tag(frozenset((site,))) if site else None

    def returned(self, m, origins) -> None:
        self._rets[m.id] |= origins

    def check(self, m, what: str) -> None:
        self.checks[m.id].add(what)

    def sink(self, kind: str, m, origins, made_only: bool = False, /, **info) -> int:
        self.sinks.append(Sink(kind, m.cls.name, m.name, m.desc, info, made_only))
        index = len(self.sinks) - 1
        self.link(origins, ("sink", m.id, index))
        return index

    # after all code was read
    def _targets(self, ref: int) -> list:
        """Bodies a call may run: the inherited one, else a few overrides."""
        cls, name, desc = self.methods[ref]
        at = cls
        for _ in range(40):
            found = self._ids.get((at, name, desc))
            if found in self.code:
                return [found]
            at = self.supers.get(at, ("",))[0]
            if not at:
                break
        out, queue, seen = [], deque((cls,)), {cls}
        while queue and len(seen) < 200:
            for child in self._children.get(queue.popleft(), ()):
                if child not in seen:
                    seen.add(child)
                    queue.append(child)
                    found = self._ids.get((child, name, desc))
                    if found in self.code:
                        out.append(found)
        return out if len(out) <= MAX_OVERRIDES else []

    def _summaries(self, sites: dict) -> None:
        """Adds argument -> result edges for every parameter that a method's return value depends on."""
        known: dict = defaultdict(set)
        queue, queued = deque(self._rets), set(self._rets)
        while queue:
            mid = queue.popleft()
            queued.discard(mid)
            seen, stack, new = set(), [(o, False) for o in self._rets[mid]], set()
            while stack:
                state = stack.pop()
                if state in seen:
                    continue
                seen.add(state)
                node, made = state
                if node[0] == "par" and node[1] == mid and (node[2], made) not in known[mid]:
                    new.add((node[2], made))
                stack += [(o, made or more) for o, more in self._back.get(node, ())]
            known[mid] |= new
            for site, caller, args in sites.get(mid, ()) if new else ():
                grown = {(o, made) for i, made in new if site and i < len(args) for o in args[i]} - self._back[site] if site else ()
                for o, made in grown:
                    self._back[site].add((o, made))
                    self._fwd[o].append((site, made, FLAT))
                if grown and caller in self._rets and caller not in queued:
                    queued.add(caller)
                    queue.append(caller)

    def solve(self, exported=lambda cls: False) -> dict:
        """Sink index -> hits, the best reachable source first. ``exported`` tells whether other apps can start a class."""
        self._children: dict = defaultdict(list)
        for cls, (parent, interfaces) in self.supers.items():
            for name in (parent, *interfaces):
                self._children[name].append(cls)
        sites: dict = defaultdict(list)
        for ref, rows in self._sites.items():
            for target in self._targets(ref):
                sites[target] += rows
        for target, rows in sites.items():
            back = ("ret", target)
            for site, _caller, args in rows:
                if site:
                    self._fwd[back].append((site, False, UP))
                for i, origins in enumerate(args):
                    for o in origins:
                        self._fwd[o].append((("par", target, i), False, DOWN))
        for mid, origins in self._rets.items():
            for o in origins:
                self._fwd[o].append((("ret", mid), False, FLAT))
        self._summaries(sites)
        groups: dict = defaultdict(list)
        for node in list(self._fwd):
            if node[0] == "src":
                groups[(not exported(self.methods[node[2]][0]), node[1])].append(node)
        out: dict = defaultdict(list)
        for key in sorted(groups):
            for index, hit in self._reach(sorted(groups[key])):
                out[index].append(hit)
        return out

    def _reach(self, starts: list):
        """Breadth first from sources of one kind, so the reported way is a shortest one."""
        before = {(n, False, n[1] == "nested"): None for n in starts}
        queue, found = deque(before), set()
        while queue and len(before) < MAX_STATES:
            state = queue.popleft()
            node, down, made = state
            for to, makes, way in self._fwd.get(node, ()):
                if way == UP and down:
                    continue
                if to[0] == "sink":
                    if to[2] not in found and (made or not self.sinks[to[2]].made_only):
                        found.add(to[2])
                        yield to[2], self._hit(state, to, before)
                    continue
                after = (to, to[0] not in ("fld", "xtra") and (down or way == DOWN), made or makes)
                if after not in before:
                    before[after] = state
                    queue.append(after)

    def _hit(self, state, sink, before) -> Hit:
        ids, first = [sink[1]], ()
        while state is not None:
            first, state = state[0], before[state]
            if first[0] in ("par", "site", "made", "src"):
                ids.append(first[2] if first[0] == "src" else first[1])
        steps = [mid for i, mid in enumerate(ids) if not i or ids[i - 1] != mid][::-1]
        checks = set()
        for mid in steps:
            checks |= self.checks.get(mid, set())
            for test in self._tests.get(mid, ()):
                for target in self._targets(test):
                    checks |= self.checks.get(target, set())
        return Hit(first[1], self.methods[first[2]][0], first[3],
                   tuple(f"{self.methods[mid][0]}.{self.methods[mid][1]}" for mid in steps[:20]), frozenset(checks))
