"""DEX reader with a small linear register tracker.

``Dex`` exposes the string, type, field, method and class tables and the annotations of methods and fields.
``Dex.methods`` walks the bytecode once, in address order, and reports the calls the caller is interested in
together with what is known about each argument: an ``int`` or ``str`` constant, or a :class:`~.flow.Tag` saying
where the value came from. With a :class:`~.flow.Flow` it also records what moves between methods. Branches are not
followed, so the result is a lead for a human and not a data-flow proof.
"""
from __future__ import annotations

import struct
import sys
from array import array
from dataclasses import dataclass, field
from typing import Callable, Iterator

from .flow import _TRACKED, TABLE, ZERO, Tag, effect_of

MAX_STRING_BYTES = 65_536
MAX_TEXT = 96_000_000
MAX_CODE_UNITS = 60_000_000           # per scan, over all DEX files
MAX_CLASSES = 100_000
MAX_MEMBERS = 3_000_000              # fields and methods read per file (classes may share one table)
MAX_ANNOTATION_ITEMS = 2_000_000      # values and references read per file
STATIC = 0x8                          # access flag


class DexError(ValueError):
    pass


def _widths():
    """Instruction length in 16-bit units and the kind of its destination register."""
    w, dest = [1] * 256, [0] * 256    # dest: 1 = 8-bit A, 2 = 4-bit A

    def put(first, last, width, kind=0):
        for op in range(first, last + 1):
            w[op], dest[op] = width, kind

    for base in (0x01, 0x04, 0x07):
        put(base, base, 1, 2)
        put(base + 1, base + 1, 2, 1)
        put(base + 2, base + 2, 3)
    put(0x0A, 0x0D, 1, 1)
    put(0x12, 0x12, 1, 2)
    for op, width in ((0x13, 2), (0x14, 3), (0x15, 2), (0x16, 2), (0x17, 3), (0x18, 5), (0x19, 2), (0x1A, 2),
                      (0x1B, 3), (0x1C, 2), (0x22, 2)):
        put(op, op, width, 1)
    put(0x1F, 0x1F, 2)
    put(0x20, 0x20, 2, 2)
    put(0x21, 0x21, 1, 2)
    put(0x23, 0x23, 2, 2)
    put(0x24, 0x26, 3)
    put(0x29, 0x29, 2)
    put(0x2A, 0x2C, 3)
    put(0x2D, 0x31, 2, 1)
    put(0x32, 0x3D, 2)
    put(0x44, 0x4A, 2, 1)
    put(0x4B, 0x51, 2)
    put(0x52, 0x58, 2, 2)
    put(0x59, 0x5F, 2)
    put(0x60, 0x66, 2, 1)
    put(0x67, 0x6D, 2)
    put(0x6E, 0x72, 3)
    put(0x74, 0x78, 3)
    put(0x7B, 0x8F, 1, 2)
    put(0x90, 0xAF, 2, 1)
    put(0xB0, 0xCF, 1, 2)
    put(0xD0, 0xD7, 2, 2)
    put(0xD8, 0xE2, 2, 1)
    put(0xFA, 0xFB, 4)
    put(0xFC, 0xFD, 3)
    put(0xFE, 0xFF, 2, 1)
    return w, dest


WIDTH, DEST = _widths()


def _action(op):
    """Dispatch number: 0 = only moves on, 1 = clears its destination, the rest have a handler."""
    if op == 0x00:
        return 2                      # may be a data table
    if 0x01 <= op <= 0x09:
        return 3
    if op in (0x0A, 0x0B, 0x0C):
        return 4
    if 0x12 <= op <= 0x19:
        return 5
    if op in (0x1A, 0x1B):
        return 6
    if 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:
        return 7
    if op in (0x23, 0x26) or 0x4B <= op <= 0x51:
        return 8
    if 0x32 <= op <= 0x3D or op in (0x27, 0x2B, 0x2C):
        return 9
    if op in (0x54, 0x62):
        return 10                     # iget-object, sget-object
    if op in (0x5B, 0x69):
        return 11                     # iput-object, sput-object
    if op in (0x1C, 0x22):
        return 12                     # const-class, new-instance
    return 1 if DEST[op] else 0


ACTION = tuple(_action(op) for op in range(256))


@dataclass
class Call:
    cls: str                          # "android.webkit.WebView"
    name: str
    desc: str                         # "(Ljava/lang/String;)V"
    args: tuple                       # register contents, receiver first for instance calls

    def arg(self, index: int):
        return self.args[index] if index < len(self.args) else None


@dataclass
class Method:
    cls: "Class"
    name: str
    desc: str
    calls: list = field(default_factory=list)      # interesting calls, in order
    strings: list = field(default_factory=list)    # indexes into the string table
    fields: list = field(default_factory=list)     # (class, name) of static objects read
    pairs: list = field(default_factory=list)      # (name, text): field = "text" and call("name", "text")
    invokes: int = 0                  # all calls, interesting or not
    branches: int = 0                 # conditional jumps, switches and throws
    only_call: tuple = ()             # (class, name) when there is exactly one call
    returns: object = None            # constant returned by the last return, if known
    static: bool = False
    id: int = -1                      # in the Flow, if one is recorded

    @property
    def empty(self) -> bool:
        """Calls nothing, never throws and never decides anything."""
        return not self.invokes and not self.branches

    def called(self, *names) -> bool:
        return any(c.name in names for c in self.calls)


@dataclass
class Annotations:
    fields: dict = field(default_factory=dict)         # name -> [(type, {element: value})]
    methods: dict = field(default_factory=dict)        # (name, descriptor) -> the same
    parameters: dict = field(default_factory=dict)     # (name, descriptor) -> one such list per parameter


@dataclass
class Class:
    name: str                         # "com.app.Main$1"
    super_name: str
    interfaces: tuple
    flags: int
    data: int
    static_values: int
    annotations: int = 0


def dotted(descriptor: str) -> str:
    return descriptor[1:-1].replace("/", ".") if descriptor[:1] == "L" else descriptor


def mutf8(raw: bytes) -> str:
    """Modified UTF-8: NUL as C0 80 and astral characters as surrogate pairs."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raw = raw.replace(b"\xc0\x80", b"\0")
    try:
        return raw.decode("utf-8", "surrogatepass").encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


class Dex:
    def __init__(self, data: bytes):
        if data[:4] != b"dex\n" or len(data) < 0x70 or data[7:8] != b"\0":
            raise DexError("not a DEX file")
        if struct.unpack_from("<I", data, 0x28)[0] != 0x12345678:
            raise DexError("unsupported DEX byte order")
        self.data = data
        names = ("string", "type", "proto", "field", "method", "class")
        self._tables = {}
        for i, (name, width) in enumerate(zip(names, (4, 4, 12, 8, 8, 32))):
            count, at = struct.unpack_from("<II", data, 0x38 + 8 * i)
            if count and at + count * width > len(data):
                raise DexError(f"the {name} table points outside the file")
            self._tables[name] = (count, at if count else 0)
        self.strings = self._strings()
        count, at = self._tables["type"]
        self.types = [self._string(i)[:400] for i in struct.unpack_from(f"<{count}I", data, at)]
        self._methods = self._refs("method")
        self._fields = self._refs("field")
        self._protos: dict = {}
        self._callees: dict = {}
        self._class_tags: dict = {}
        self._work = MAX_MEMBERS
        self._last: tuple = ((), ())
        self._ann_work = MAX_ANNOTATION_ITEMS

    def _string(self, index) -> str:
        return self.strings[index] if index < len(self.strings) else ""

    def _type(self, index) -> str:
        return self.types[index] if index < len(self.types) else ""

    def _strings(self) -> list:
        data, (count, at) = self.data, self._tables["string"]
        out, left = [], MAX_TEXT
        for start in struct.unpack_from(f"<{count}I", data, at):
            for start in range(start, min(start + 5, len(data))):     # skips the length, which is not needed
                if data[start] < 0x80:
                    break
            start += 1
            end = data.find(b"\0", start, start + MAX_STRING_BYTES) if left > 0 else start
            raw = data[start:end if end >= 0 else start + MAX_STRING_BYTES]
            left -= len(raw)
            out.append(mutf8(raw))
        return out

    def _refs(self, table) -> list:
        """``(class index, proto or type index, name)`` rows."""
        count, at = self._tables[table]
        flat = struct.iter_unpack("<HHI", self.data[at:at + 8 * count])
        return [(c, p, self._string(n)) for c, p, n in flat]

    def _desc(self, proto: int) -> str:
        if proto not in self._protos:
            count, at = self._tables["proto"]
            value = "()V"
            if proto < count:
                _shorty, ret, params = struct.unpack_from("<III", self.data, at + 12 * proto)
                value = "(" + "".join(self._type_list(params)) + ")" + self._type(ret)
            self._protos[proto] = value
        return self._protos[proto]

    def _type_list(self, at: int) -> list:
        if not at or at + 4 > len(self.data):
            return []
        count = struct.unpack_from("<I", self.data, at)[0]
        count = min(count, 256, (len(self.data) - at - 4) // 2)
        return [self._type(i) for i in struct.unpack_from(f"<{count}H", self.data, at + 4)]

    def classes(self) -> Iterator[Class]:
        count, at = self._tables["class"]
        for i in range(min(count, MAX_CLASSES)):
            cls, flags, parent, interfaces, _src, annotations, body, static = struct.unpack_from("<8I", self.data, at + 32 * i)
            yield Class(dotted(self._type(cls)), dotted(self._type(parent)),
                        tuple(dotted(t) for t in self._type_list(interfaces)), flags, body, static, annotations)

    def _leb(self, at: int) -> tuple:
        value = shift = 0
        while True:
            byte = self.data[at]
            at += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80 or shift > 28:
                return value & 0xFFFFFFFF, at

    def _members(self, cls: Class) -> tuple:
        """``(static field indexes, instance field indexes, [(method index, code offset, flags)])`` of a class."""
        if not cls.data:
            return [], [], []
        if self._last[0] == (cls.name, cls.data):      # asked for fields, constants and code one after the other
            return self._last[1]
        at, counts = cls.data, []
        for _ in range(4):
            value, at = self._leb(at)
            counts.append(min(value, 65_536))
        self._work -= sum(counts)
        if self._work < 0:
            raise IndexError("too many members")
        statics, fields, methods, index = [], [], [], 0
        for n in range(counts[0] + counts[1]):
            diff, at = self._leb(at)
            _flags, at = self._leb(at)
            index = diff if n in (0, counts[0]) else index + diff
            (statics if n < counts[0] else fields).append(index)
        for n in range(counts[2] + counts[3]):
            diff, at = self._leb(at)
            flags, at = self._leb(at)
            code, at = self._leb(at)
            index = diff if n in (0, counts[2]) else index + diff
            if index < len(self._methods) and code:
                methods.append((index, code, flags))
        self._last = (cls.name, cls.data), (statics, fields, methods)
        return self._last[1]

    def constants(self, cls: Class) -> list:
        """``(field name, text)`` of static final strings, such as the fields of BuildConfig."""
        if not cls.static_values:
            return []
        out, data = [], self.data
        try:
            statics = self._members(cls)[0]
            count, at = self._leb(cls.static_values)
            for index in statics[:min(count, 20_000)]:
                head = data[at]
                at += 1
                kind, size = head & 0x1F, (head >> 5) + 1
                if kind in (0x1C, 0x1D):      # arrays and annotations have no fixed size
                    break
                if kind in (0x1E, 0x1F):      # null and boolean live in the header byte
                    continue
                if kind == 0x17 and index < len(self._fields):
                    out.append((self._fields[index][2], self._string(int.from_bytes(data[at:at + size], "little"))))
                at += size
        except IndexError:
            pass
        return out

    def field_names(self, cls: Class) -> list:
        """Names of the instance fields."""
        try:
            return [self._fields[i][2] for i in self._members(cls)[1][:200] if i < len(self._fields)]
        except IndexError:
            return []

    # ── annotations ──────────────────────────────────────────────────────────
    def annotated(self, cls: Class) -> "Annotations":
        """Runtime and class annotations of the fields, methods and parameters. Damaged tables give what was read."""
        out = Annotations()
        if not cls.annotations:
            return out
        try:
            _own, *counts = struct.unpack_from("<IIII", self.data, cls.annotations)
            at = cls.annotations + 16
            for table, count in zip((out.fields, out.methods, out.parameters), counts):
                for _ in range(min(count, 65_536)):
                    index, where = struct.unpack_from("<II", self.data, at)
                    at += 8
                    if table is out.parameters:
                        size = min(struct.unpack_from("<I", self.data, where)[0], 256)
                        table[self._method_ref(index)] = [
                            self._annotation_set(ref) for ref in struct.unpack_from(f"<{size}I", self.data, where + 4)]
                    elif table is out.methods:
                        table[self._method_ref(index)] = self._annotation_set(where)
                    elif index < len(self._fields):
                        table[self._fields[index][2]] = self._annotation_set(where)
        except (struct.error, IndexError):
            pass
        return out

    def _method_ref(self, index: int) -> tuple:
        """``(name, descriptor)`` of a method."""
        _cls, proto, name = self._methods[index]
        return name, self._desc(proto)

    def _spend(self) -> None:
        self._ann_work -= 1
        if self._ann_work < 0:            # many classes may point at one large set
            raise IndexError("too many annotations")

    def _annotation_set(self, at: int) -> list:
        """``[(type, {element: value})]``."""
        if not at:
            return []
        out = []
        for where in struct.unpack_from(f"<{min(struct.unpack_from('<I', self.data, at)[0], 256)}I", self.data, at + 4):
            self._spend()
            if self.data[where] <= 1:     # visibility: build or runtime; 2 is the compiler's own
                out.append(self._annotation(where + 1, 0)[0])
        return out

    def _annotation(self, at: int, depth: int) -> tuple:
        kind, at = self._leb(at)
        size, at = self._leb(at)
        values = {}
        for _ in range(min(size, 256)):
            name, at = self._leb(at)
            values[self._string(name)], at = self._value(at, depth + 1)
        return (dotted(self._type(kind)), values), at

    def _value(self, at: int, depth: int) -> tuple:
        """One encoded value: text, number, boolean, list, nested annotation, or the name of a type or enum constant."""
        self._spend()
        if depth > 8:
            raise IndexError("annotation nested too deep")
        kind, size = self.data[at] & 0x1F, (self.data[at] >> 5) + 1
        at += 1
        if kind == 0x1C:
            count, at = self._leb(at)
            out = []
            for _ in range(count):
                item, at = self._value(at, depth + 1)
                out.append(item)
            return out, at
        if kind == 0x1D:
            return self._annotation(at, depth)
        if kind in (0x1E, 0x1F):
            return (size > 1 if kind == 0x1F else None), at
        number = int.from_bytes(self.data[at:at + size], "little")
        if kind == 0x17:
            return self._string(number), at + size
        if kind == 0x18:
            return dotted(self._type(number)), at + size
        if kind == 0x1B:
            return (self._fields[number][2] if number < len(self._fields) else ""), at + size
        return number, at + size

    # ── code ─────────────────────────────────────────────────────────────────
    def methods(self, cls: Class, wanted: Callable, budget: list, flow=None, bridges=frozenset()) -> Iterator[Method]:
        """Decoded methods of ``cls``. ``wanted(class, name)`` selects the calls to report; ``budget[0]`` is the
        number of code units left. ``flow`` records what moves between methods; ``bridges`` names those a page can call."""
        try:
            members = self._members(cls)[2]
        except IndexError:
            return
        for index, code, flags in members:
            if budget[0] <= 0:
                return
            _cls, proto, name = self._methods[index]
            method = Method(cls, name, self._desc(proto), static=bool(flags & STATIC))
            try:
                self._walk(method, code, wanted, budget, flow, (name, method.desc) in bridges)
            except (struct.error, IndexError):
                pass                  # damaged code: keep what was read
            yield method

    def _callee(self, index, wanted, flow):
        """Cached ``(class, name, descriptor, report?, effect, id of an own method)`` of a method reference."""
        row = self._callees.get(index)
        if row is None:
            if index >= len(self._methods):
                row = ("", "", "()V", False, None, None)
            else:
                c, proto, name = self._methods[index]
                cls, desc = dotted(self._type(c)), self._desc(proto)
                effect = effect_of(cls, name, desc) if flow else None
                own = flow.ident(cls, name, desc) if flow and not effect and cls[:1] != "[" and flow.own(cls) else None
                row = (cls, name, desc, bool(wanted(cls, name)), effect, own)
            self._callees[index] = row
        return row

    def _class_tag(self, op, index, flow):
        """Tag of a class constant or of a new object of one of the app's own classes."""
        key = (op, index)
        if key not in self._class_tags:
            name = dotted(self._type(index))
            own = flow is not None and name[:1] != "[" and flow.own(name)
            self._class_tags[key] = Tag(mark=("type:" if op == 0x1C else "class:") + name) if own else None
        return self._class_tags[key]

    def _followed_field(self, index):
        """Graph node of a field whose type is worth following, else ``None``."""
        if index >= len(self._fields):
            return None
        c, kind, name = self._fields[index]
        return ("fld", dotted(self._type(c)), name) if self._type(kind) in _TRACKED else None

    def _walk(self, m: Method, offset: int, wanted, budget, flow, bridge):
        size = struct.unpack_from("<I", self.data, offset + 12)[0]
        size = min(size, (len(self.data) - offset - 16) // 2, budget[0])
        budget[0] -= size + 8
        code = array("H", self.data[offset + 16:offset + 16 + 2 * size])
        if sys.byteorder == "big":
            code.byteswap()
        regs: dict = {}
        if flow:
            registers, words = struct.unpack_from("<HH", self.data, offset)
            regs = {registers - words + at: tag for at, tag in flow.enter(m, bridge).items() if at < words}
        result = None
        i = 0
        while i < size:
            word = code[i]
            op = word & 0xFF
            action = ACTION[op]
            if action == 0:
                if 0x0E <= op <= 0x11:
                    m.returns = regs.get(word >> 8) if op != 0x0E else None
                    if flow and op == 0x11 and type(m.returns) is Tag and m.returns.origins:
                        flow.returned(m, m.returns.origins)
            elif action == 1:
                regs.pop(word >> 8 if DEST[op] == 1 else word >> 8 & 15, None)
            elif action == 7:         # invoke
                cls, name, desc, report, effect, own = self._callee(code[i + 1], wanted, flow)
                m.invokes += 1
                m.only_call = (cls, name) if m.invokes == 1 else ()
                result = None
                if op >= 0x74:
                    args = tuple(range(code[i + 2], code[i + 2] + (word >> 8)))
                else:
                    n, more = word >> 12, code[i + 2]
                    args = (more & 15, more >> 4 & 15, more >> 8 & 15, more >> 12, word >> 8 & 15)[:n]
                if report or effect or regs or own is not None:
                    values = tuple(regs.get(a) for a in args)
                    if report:
                        m.calls.append(Call(cls, name, desc, _narrow(values, desc, op in (0x71, 0x77))))
                    if len(values) > 1 and type(values[-1]) is str and type(values[-2]) is str and not effect:
                        m.pairs.append(values[-2:])
                    if effect:
                        result = effect((flow, m, i), name, desc, values, args, regs)
                    else:
                        if own is not None:
                            result = flow.call(m, i, own, desc, _narrow(values, desc, op in (0x71, 0x77)))
                        for a, v in zip(args, values):
                            if type(v) is Tag and v.fixed in ("zero", "table"):
                                regs.pop(a, None)     # the callee may fill the array (SecureRandom.nextBytes)
            elif action == 4:         # move-result
                if result is None:
                    regs.pop(word >> 8, None)
                else:
                    regs[word >> 8] = result
                result = None
            elif action == 6:         # const-string
                index = code[i + 1] | (code[i + 2] << 16 if op == 0x1B else 0)
                regs[word >> 8] = self._string(index)
                m.strings.append(index)
            elif action == 5:         # const
                if op == 0x12:
                    value = word >> 12
                    regs[word >> 8 & 15] = value - 16 if value & 8 else value
                else:
                    value = code[i + 1]
                    if op in (0x14, 0x17):
                        value |= code[i + 2] << 16
                    elif op == 0x15:
                        value <<= 16
                    elif op in (0x13, 0x16) and value & 0x8000:
                        value -= 0x10000
                    if op in (0x18, 0x19):
                        regs.pop(word >> 8, None)
                    else:
                        regs[word >> 8] = value
            elif action == 3:         # move
                kind = (op - 1) % 3
                a, b = ((word >> 8 & 15, word >> 12) if kind == 0 else
                        (word >> 8, code[i + 1]) if kind == 1 else (code[i + 1], code[i + 2]))
                if b in regs:
                    regs[a] = regs[b]
                else:
                    regs.pop(a, None)
            elif action == 8:         # arrays
                if op == 0x23:
                    byte_array = self._type(code[i + 1]) == "[B"
                    if byte_array:
                        regs[word >> 8 & 15] = ZERO
                    else:
                        regs.pop(word >> 8 & 15, None)
                elif op == 0x26:
                    regs[word >> 8] = TABLE
                elif type(regs.get(code[i + 1] & 0xFF)) is Tag:
                    del regs[code[i + 1] & 0xFF]
            elif action == 9:
                m.branches += 1
            elif action == 10:
                to = word >> 8 if op == 0x62 else word >> 8 & 15
                node = self._followed_field(code[i + 1]) if flow else None
                if node and flow.own(node[1]):
                    regs[to] = Tag(frozenset((node,)))
                else:
                    regs.pop(to, None)
                if op == 0x62 and code[i + 1] < len(self._fields):
                    c, _t, name = self._fields[code[i + 1]]
                    m.fields.append((dotted(self._type(c)), name))
            elif action == 12:
                tag = self._class_tag(op, code[i + 1], flow)
                if tag:
                    regs[word >> 8] = tag
                else:
                    regs.pop(word >> 8, None)
            elif action == 11:
                value = regs.get(word >> 8 if op == 0x69 else word >> 8 & 15)
                if flow and type(value) is Tag and value.origins:
                    node = self._followed_field(code[i + 1])
                    if node:
                        flow.link(value.origins, node)
                if type(value) is str and code[i + 1] < len(self._fields):
                    m.pairs.append((self._fields[code[i + 1]][2], value))
            elif word:                # nop: 0x0100/0x0200 switch tables, 0x0300 array data
                count = code[i + 1]
                if word == 0x0100:
                    i += count * 2 + 4
                    continue
                if word == 0x0200:
                    i += count * 4 + 2
                    continue
                if word == 0x0300:
                    i += (count * (code[i + 2] | code[i + 3] << 16) + 1) // 2 + 4
                    continue
            i += WIDTH[op]


def _narrow(values, desc, static):
    """Drop the second half of long/double arguments so positions match the descriptor."""
    if "J" not in desc and "D" not in desc:
        return values
    out, i = ([] if static else [values[0] if values else None]), 0 if static else 1
    at = 1
    while at < len(desc) and desc[at] != ")":
        kind = desc[at]
        array_type = kind == "["
        while desc[at] == "[":
            at += 1
        at = desc.find(";", at) + 1 if desc[at] == "L" else at + 1
        if at <= 0:
            break
        out.append(values[i] if i < len(values) else None)
        i += 2 if kind in "JD" and not array_type else 1
    return tuple(out)
