"""Decoder backend: a registry of encoders/decoders plus layered "smart decode".

Purpose
    Everything the Decoder panel needs to turn a value into another
    representation and back: percent-encoding, HTML entities, the Base-N
    family, hex/binary/octal strings, JavaScript and JSON escapes, Unicode
    forms, UTF-16/UTF-7, gzip/zlib/deflate, Quoted-Printable, Punycode/IDNA,
    ROT13/ROT47, JWT splitting, epoch timestamps, query-string/JSON
    conversion, one-way digests and byte statistics.  ``detect`` ranks which
    encodings a value plausibly carries and ``smart_decode`` peels confident
    layers one at a time.

Limits
    * Pure data transformation: no network, no filesystem, no subprocess.
    * Every operation is bounded: ``MAX_INPUT`` per call, ``MAX_OUTPUT`` per
      result (this is also the decompression cap), ``MAX_CHAIN_STEPS`` per
      chain and ``MAX_LAYERS`` for smart decode.  Oversized data raises
      ``CodecError`` instead of being silently cut.
    * ``detect`` is a heuristic.  Confidence is a ranking aid, not proof, and
      it is deliberately conservative so that ordinary words are not reported
      as Base64 or hex.
    * The JWT codec only splits and re-joins a token.  It never verifies or
      creates a signature.  Digests are one-way; ``identify_hash`` names
      candidate formats by shape only and does no cracking.
    * IDNA uses the standard library codec (IDNA 2003 rules).  JSON
      pretty/minify re-serialises, so number spelling and duplicate keys are
      normalised.  HTML decoding follows HTML5, so references to NUL and
      other disallowed code points do not survive a round trip.
    * A decoder that yields bytes returns ``str`` when those bytes are valid
      UTF-8 and ``bytes`` otherwise.
"""
from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import html
import html.entities
import json
import math
import quopri
import re
import unicodedata
import zlib
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping, Optional, Union
from urllib.parse import parse_qsl, quote, quote_plus, unquote_to_bytes, urlencode

from raven.analyzers.base import MAX_INPUT_CHARS, bound, clip, redact

__all__ = [
    "CODECS",
    "ChainResult",
    "ChainStep",
    "Codec",
    "CodecError",
    "Guess",
    "MAX_CHAIN_STEPS",
    "MAX_INPUT",
    "MAX_LAYERS",
    "MAX_OUTPUT",
    "SMART_MIN_CONFIDENCE",
    "apply",
    "chain",
    "detect",
    "identify_hash",
    "list_codecs",
    "smart_decode",
    "to_bytes",
    "to_text",
]

Data = Union[bytes, str]

MAX_INPUT = MAX_INPUT_CHARS        # bytes or characters accepted by one operation
MAX_OUTPUT = 8_000_000             # bytes or characters one operation may produce
MAX_CHAIN_STEPS = 16
MAX_LAYERS = 16                    # hard ceiling for smart_decode(max_layers=...)
SMART_MIN_CONFIDENCE = 0.6         # smart_decode ignores guesses below this
DEFAULT_PREVIEW_CHARS = 4096

_MAX_BIGINT_BYTES = 8192           # Base58 is quadratic in the input length
_MAX_NAME_CHARS = 1024             # Punycode / IDNA labels are short by definition
_MAX_KEY_BYTES = 4096
_MAX_HASH_CHARS = 1024
_MAX_QUERY_FIELDS = 10_000
_MIN_REPORTED_CONFIDENCE = 0.2
_TRIAL_INFLATE_BYTES = 65_536
_SECRET_PARAMS = frozenset({"key", "secret", "password", "token"})


class CodecError(ValueError):
    """Raised for unknown codecs, invalid input and exceeded size limits.

    The message never contains the input data.
    """

    def __init__(self, message: str, *, codec_id: str = "", direction: str = ""):
        super().__init__(message)
        self.codec_id = codec_id
        self.direction = direction


class _TooLarge(CodecError):
    """A decompressed stream hit the output cap (the stream itself was valid so far)."""


# --------------------------------------------------------------------------
# Value helpers
# --------------------------------------------------------------------------

def to_bytes(data: Data) -> bytes:
    """UTF-8 bytes of ``data`` (bytes pass through unchanged)."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    return str(data).encode("utf-8", "surrogatepass")


def to_text(data: Data) -> str:
    """Lenient text view of ``data`` for display; undecodable bytes become U+FFFD."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data).decode("utf-8", "replace")
    return str(data)


def _text(data: Data) -> str:
    """Strict text view for operations that only make sense on characters."""
    if isinstance(data, str):
        return data
    try:
        return bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        raise CodecError("input is not valid UTF-8 text") from None


def _ascii(data: Data) -> str:
    """Text view for decoders whose alphabet is ASCII; never fails, validation follows."""
    if isinstance(data, str):
        return data
    return bytes(data).decode("latin-1")


def _small_text(data: Data, limit: int, what: str) -> str:
    text = _text(data).strip()
    if len(text) > limit:
        raise CodecError(f"{what} is longer than {limit} characters")
    return text


def _unspace(text: str) -> str:
    return "".join(text.split())


def _normalise(value: Data) -> Data:
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value)
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value
    return value


class _CharTable(dict):
    """Lazy ``str.translate`` table: each code point's replacement is computed once."""

    def __init__(self, fn: Callable[[int], Any]):
        super().__init__()
        self._fn = fn

    def __missing__(self, codepoint: int) -> Any:
        value = self._fn(codepoint)
        self[codepoint] = value
        return value


def _map_chars(text: str, fn: Callable[[int], Any]) -> str:
    return text.translate(_CharTable(fn))


def _reject_constant(_name: str) -> Any:
    raise CodecError("JSON contains a non-finite number (NaN or Infinity)")


def _loads(text: str) -> Any:
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except CodecError:
        raise
    except RecursionError:
        raise CodecError("JSON is nested too deeply") from None
    except ValueError:
        raise CodecError("input is not valid JSON") from None


def _dumps(value: Any, **options: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False, **options)
    except RecursionError:
        raise CodecError("JSON is nested too deeply") from None
    except ValueError:
        raise CodecError("JSON contains a number that cannot be written (out of range)") from None


def _compact(value: Any) -> str:
    return _dumps(value, separators=(",", ":"))


# --------------------------------------------------------------------------
# URL percent-encoding
# --------------------------------------------------------------------------

# Characters encodeURI() leaves alone: reserved delimiters plus unreserved marks.
_URI_SAFE = ";/?:@&=+$,#-_.!~*'()"


def _url_component_enc(data: Data) -> str:
    return quote(to_bytes(data), safe="")


def _url_full_enc(data: Data) -> str:
    return quote(to_bytes(data), safe=_URI_SAFE)


def _url_all_enc(data: Data) -> str:
    raw = to_bytes(data)
    return "%" + raw.hex("%").upper() if raw else ""


def _url_form_enc(data: Data) -> str:
    return quote_plus(to_bytes(data), safe="")


def _url_double_enc(data: Data) -> str:
    return quote(quote(to_bytes(data), safe=""), safe="")


def _url_dec(data: Data) -> bytes:
    return unquote_to_bytes(to_bytes(data))


def _url_form_dec(data: Data) -> bytes:
    return unquote_to_bytes(to_bytes(data).replace(b"+", b" "))


def _url_double_dec(data: Data) -> bytes:
    return unquote_to_bytes(unquote_to_bytes(to_bytes(data)))


# --------------------------------------------------------------------------
# HTML entities
# --------------------------------------------------------------------------

_HTML_BASIC = {ord("&"): "&amp;", ord("<"): "&lt;", ord(">"): "&gt;", ord('"'): "&quot;", ord("'"): "&#x27;"}
# Bounded entity shapes; used when html.unescape refuses an over-long number.
_ENTITY_BOUNDED_RE = re.compile(r"&(?:#[xX][0-9A-Fa-f]{1,8}|#[0-9]{1,10}|[A-Za-z][A-Za-z0-9]{1,31});?")
_ENTITY_DETECT_RE = re.compile(r"&(#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,30});")


def _html_named_char(codepoint: int) -> Any:
    if codepoint in _HTML_BASIC:
        return _HTML_BASIC[codepoint]
    if codepoint > 127:
        name = html.entities.codepoint2name.get(codepoint)
        if name:
            return f"&{name};"
    return codepoint


def _html_named_enc(data: Data) -> str:
    return _map_chars(_text(data), _html_named_char)


def _html_decimal_enc(data: Data) -> str:
    return _map_chars(_text(data), lambda cp: f"&#{cp};")


def _html_hex_enc(data: Data) -> str:
    return _map_chars(_text(data), lambda cp: f"&#x{cp:X};")


def _html_dec(data: Data) -> str:
    text = _text(data)
    if "&" not in text:
        return text
    try:
        return html.unescape(text)
    except ValueError:
        # A numeric reference with thousands of digits trips the interpreter's
        # integer-parsing limit; resolve bounded tokens one by one instead.
        return _ENTITY_BOUNDED_RE.sub(lambda m: html.unescape(m.group(0)), text)


# --------------------------------------------------------------------------
# Base64 / Base32 / Base58 / Base85
# --------------------------------------------------------------------------

_B64_BODY_RE = re.compile(r"[A-Za-z0-9+/]*")
_B64URL_BODY_RE = re.compile(r"[A-Za-z0-9_-]*")
_B64_URL_TO_STD = str.maketrans("-_", "+/")
_B32_BODY_RE = re.compile(r"[A-Z2-7]*")
_B32HEX_BODY_RE = re.compile(r"[0-9A-V]*")
_B32_TAILS = (0, 2, 4, 5, 7)
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {char: index for index, char in enumerate(_B58_ALPHABET)}


def _b64_enc(data: Data) -> str:
    return base64.b64encode(to_bytes(data)).decode("ascii")


def _b64_nopad_enc(data: Data) -> str:
    return _b64_enc(data).rstrip("=")


def _b64url_enc(data: Data) -> str:
    return base64.urlsafe_b64encode(to_bytes(data)).decode("ascii")


def _b64url_nopad_enc(data: Data) -> str:
    return _b64url_enc(data).rstrip("=")


def _b64_dec(data: Data) -> bytes:
    """Tolerant: either alphabet, optional or missing padding, embedded whitespace."""
    text = _unspace(_ascii(data)).translate(_B64_URL_TO_STD).rstrip("=")
    if not _B64_BODY_RE.fullmatch(text):
        raise CodecError("input has characters outside the Base64 alphabet")
    if len(text) % 4 == 1:
        raise CodecError("Base64 input has an impossible length")
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _b32_generic_dec(data: Data, body_re: "re.Pattern[str]", decoder: Callable[[str], bytes]) -> bytes:
    text = _unspace(_ascii(data)).upper().rstrip("=")
    if not body_re.fullmatch(text):
        raise CodecError("input has characters outside the Base32 alphabet")
    if len(text) % 8 not in _B32_TAILS:
        raise CodecError("Base32 input has an impossible length")
    return decoder(text + "=" * (-len(text) % 8))


def _b32_enc(data: Data) -> str:
    return base64.b32encode(to_bytes(data)).decode("ascii")


def _b32_dec(data: Data) -> bytes:
    return _b32_generic_dec(data, _B32_BODY_RE, base64.b32decode)


def _b32hex_enc(data: Data) -> str:
    return base64.b32hexencode(to_bytes(data)).decode("ascii")


def _b32hex_dec(data: Data) -> bytes:
    return _b32_generic_dec(data, _B32HEX_BODY_RE, base64.b32hexdecode)


def _b58_enc(data: Data) -> str:
    raw = to_bytes(data)
    if len(raw) > _MAX_BIGINT_BYTES:
        raise CodecError(f"Base58 input is limited to {_MAX_BIGINT_BYTES} bytes")
    number = int.from_bytes(raw, "big")
    digits = []
    while number:
        number, remainder = divmod(number, 58)
        digits.append(_B58_ALPHABET[remainder])
    zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * zeros + "".join(reversed(digits))


def _b58_dec(data: Data) -> bytes:
    text = _unspace(_ascii(data))
    if len(text) > _MAX_BIGINT_BYTES * 2:
        raise CodecError(f"Base58 input is limited to {_MAX_BIGINT_BYTES * 2} characters")
    number = 0
    for char in text:
        index = _B58_INDEX.get(char)
        if index is None:
            raise CodecError("input has characters outside the Base58 alphabet")
        number = number * 58 + index
    zeros = len(text) - len(text.lstrip("1"))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * zeros + body


def _b85_enc(data: Data) -> str:
    return base64.b85encode(to_bytes(data)).decode("ascii")


def _b85_dec(data: Data) -> bytes:
    text = _unspace(_ascii(data))
    if not text.isascii():
        raise CodecError("input has characters outside the Base85 alphabet")
    return base64.b85decode(text)


def _a85_enc(data: Data, adobe: bool = False) -> str:
    return base64.a85encode(to_bytes(data), adobe=bool(adobe)).decode("ascii")


def _a85_dec(data: Data, **_: Any) -> bytes:
    text = _ascii(data).strip()
    if not text.isascii():
        raise CodecError("input has characters outside the Ascii85 alphabet")
    return base64.a85decode(text, adobe=text.startswith("<~"))


# --------------------------------------------------------------------------
# Hex, binary, octal and decimal byte strings
# --------------------------------------------------------------------------

# Prefixes and separators every hex decoder strips before validating.
_HEX_NOISE_RE = re.compile(r"(?<![0-9A-Fa-f])0[xX]|\\[xX]|[\s:,;-]")
_HEX_BODY_RE = re.compile(r"[0-9A-Fa-f]*")
_BIN_TABLE = tuple(format(value, "08b") for value in range(256))
_OCT_TABLE = tuple(format(value, "03o") for value in range(256))
_DEC_TABLE = tuple(str(value) for value in range(256))
_BIN_BODY_RE = re.compile(r"[01]*")
_OCT_TEXT_RE = re.compile(r"[0-7\s,]*")
_DEC_TEXT_RE = re.compile(r"[0-9\s,]*")


def _hex_enc(data: Data, upper: bool = False) -> str:
    digits = to_bytes(data).hex()
    return digits.upper() if upper else digits


def _hex_0x_enc(data: Data, upper: bool = False) -> str:
    digits = _hex_enc(data, upper)
    return "0x" + digits if digits else ""


def _hex_escaped_enc(data: Data, upper: bool = False) -> str:
    raw = to_bytes(data)
    if not raw:
        return ""
    digits = raw.hex(":").upper() if upper else raw.hex(":")
    return "\\x" + digits.replace(":", "\\x")


def _hex_spaced_enc(data: Data, upper: bool = False) -> str:
    digits = to_bytes(data).hex(" ")
    return digits.upper() if upper else digits


def _hex_colon_enc(data: Data, upper: bool = False) -> str:
    digits = to_bytes(data).hex(":")
    return digits.upper() if upper else digits


def _hex_c_enc(data: Data, upper: bool = False) -> str:
    raw = to_bytes(data)
    if not raw:
        return ""
    digits = raw.hex(":").upper() if upper else raw.hex(":")
    return "0x" + digits.replace(":", ", 0x")


def _hex_dec(data: Data, **_: Any) -> bytes:
    text = _HEX_NOISE_RE.sub("", _ascii(data))
    if not _HEX_BODY_RE.fullmatch(text):
        raise CodecError("input has characters that are not hexadecimal digits")
    if len(text) % 2:
        raise CodecError("hex input has an odd number of digits")
    return bytes.fromhex(text)


def _binary_enc(data: Data) -> str:
    return " ".join(map(_BIN_TABLE.__getitem__, to_bytes(data)))


def _binary_dec(data: Data) -> bytes:
    bits = _unspace(_ascii(data))
    if not _BIN_BODY_RE.fullmatch(bits):
        raise CodecError("binary input may only contain 0, 1 and whitespace")
    if len(bits) % 8:
        raise CodecError("binary input is not a whole number of 8-bit groups")
    return int(bits, 2).to_bytes(len(bits) // 8, "big") if bits else b""


def _byte_tokens(data: Data, text_re: "re.Pattern[str]", base: int, what: str) -> bytes:
    text = _ascii(data)
    if not text_re.fullmatch(text):
        raise CodecError(f"{what} input may only contain digits, whitespace and commas")
    tokens = text.replace(",", " ").split()
    if base == 8 and len(tokens) == 1 and len(tokens[0]) > 3:
        packed = tokens[0]
        if len(packed) % 3:
            raise CodecError("unseparated octal input is not a whole number of 3-digit groups")
        tokens = [packed[i:i + 3] for i in range(0, len(packed), 3)]
    out = bytearray()
    for token in tokens:
        if len(token) > 3:
            raise CodecError(f"{what} input has a group longer than three digits")
        value = int(token, base)
        if value > 255:
            raise CodecError(f"{what} input has a group above 255")
        out.append(value)
    return bytes(out)


def _octal_enc(data: Data) -> str:
    return " ".join(map(_OCT_TABLE.__getitem__, to_bytes(data)))


def _octal_dec(data: Data) -> bytes:
    return _byte_tokens(data, _OCT_TEXT_RE, 8, "octal")


def _decimal_enc(data: Data) -> str:
    return " ".join(map(_DEC_TABLE.__getitem__, to_bytes(data)))


def _decimal_dec(data: Data) -> bytes:
    return _byte_tokens(data, _DEC_TEXT_RE, 10, "decimal")


# --------------------------------------------------------------------------
# JavaScript and JSON string escapes
# --------------------------------------------------------------------------

_JS_ESCAPE_RE = re.compile(
    r"\\(?:u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2})"
    r"|([0-3][0-7]{0,2}|[4-7][0-7]?)|(\r\n|[\s\S]))"
)
_JS_SIMPLE = {
    "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v",
    # A backslash before a line terminator is a line continuation.
    "\n": "", "\r": "", "\r\n": "", "\u2028": "", "\u2029": "",
}
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _utf16_units(codepoint: int) -> str:
    if codepoint < 0x10000:
        return f"\\u{codepoint:04x}"
    offset = codepoint - 0x10000
    return f"\\u{0xD800 + (offset >> 10):04x}\\u{0xDC00 + (offset & 0x3FF):04x}"


def _js_unicode_enc(data: Data) -> str:
    return _map_chars(_text(data), _utf16_units)


def _js_codepoint_enc(data: Data) -> str:
    return _map_chars(_text(data), lambda cp: f"\\u{{{cp:x}}}")


def _js_hex_enc(data: Data) -> str:
    return _map_chars(_text(data), lambda cp: f"\\x{cp:02x}" if cp < 0x100 else _utf16_units(cp))


def _js_octal_enc(data: Data) -> str:
    return _map_chars(_text(data), lambda cp: f"\\{cp:03o}" if cp < 0x100 else _utf16_units(cp))


def _js_unescape_match(match: "re.Match[str]") -> str:
    braced, unit, byte, octal, single = match.groups()
    if braced is not None:
        codepoint = int(braced, 16)
        return chr(codepoint) if codepoint <= 0x10FFFF else match.group(0)
    if unit is not None:
        return chr(int(unit, 16))
    if byte is not None:
        return chr(int(byte, 16))
    if octal is not None:
        return chr(int(octal, 8))
    if single in ("u", "x"):
        return match.group(0)   # malformed \u / \x stays visible instead of losing the backslash
    return _JS_SIMPLE.get(single, single)


def _js_dec(data: Data) -> str:
    """Resolve \\uXXXX, \\u{...}, \\xXX, legacy octal and single-character escapes."""
    text = _text(data)
    if "\\" not in text:
        return text
    out = _JS_ESCAPE_RE.sub(_js_unescape_match, text)
    if _SURROGATE_RE.search(out):
        # Join surrogate pairs; a lone surrogate cannot be encoded later, so it becomes U+FFFD.
        out = out.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return out


def _json_string_enc(data: Data, ensure_ascii: bool = True) -> str:
    return json.dumps(_text(data), ensure_ascii=bool(ensure_ascii))


def _json_string_dec(data: Data, **_: Any) -> str:
    text = _text(data).strip()
    if not (len(text) >= 2 and text.startswith('"') and text.endswith('"')):
        text = f'"{text}"'
    value = _loads(text)
    if not isinstance(value, str):
        raise CodecError("input is not a JSON string")
    return value


# --------------------------------------------------------------------------
# Unicode forms and legacy UTF encodings
# --------------------------------------------------------------------------

_CODEPOINT_TOKEN_RE = re.compile(r"(?:[Uu]\+|\\[Uu]|0[xX])?([0-9A-Fa-f]{1,6})")
_TOKEN_SPLIT_RE = re.compile(r"[\s,]+")


def _normaliser(form: str) -> Callable[[Data], str]:
    def run(data: Data) -> str:
        return unicodedata.normalize(form, _text(data))
    return run


def _codepoints_enc(data: Data) -> str:
    return _map_chars(_text(data), lambda cp: f"U+{cp:04X} ").rstrip(" ")


def _codepoints_dec(data: Data) -> str:
    chars = []
    for token in _TOKEN_SPLIT_RE.split(_text(data).strip()):
        if not token:
            continue
        match = _CODEPOINT_TOKEN_RE.fullmatch(token)
        if match is None:
            raise CodecError("expected code points such as U+0041 separated by spaces")
        codepoint = int(match.group(1), 16)
        if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
            raise CodecError("code point is outside the Unicode scalar range")
        chars.append(chr(codepoint))
    return "".join(chars)


def _utf16le_enc(data: Data) -> bytes:
    return _text(data).encode("utf-16-le")


def _utf16le_dec(data: Data) -> str:
    raw = to_bytes(data)
    return (raw[2:] if raw.startswith(b"\xff\xfe") else raw).decode("utf-16-le")


def _utf16be_enc(data: Data) -> bytes:
    return _text(data).encode("utf-16-be")


def _utf16be_dec(data: Data) -> str:
    raw = to_bytes(data)
    return (raw[2:] if raw.startswith(b"\xfe\xff") else raw).decode("utf-16-be")


def _utf7_enc(data: Data) -> str:
    return _text(data).encode("utf-7").decode("ascii")


def _utf7_dec(data: Data) -> str:
    return to_bytes(data).decode("utf-7")


# --------------------------------------------------------------------------
# Compression (decompression is capped to defuse decompression bombs)
# --------------------------------------------------------------------------

_GZIP_MAGIC = b"\x1f\x8b\x08"
_WBITS_GZIP, _WBITS_ZLIB, _WBITS_RAW = 31, 15, -15


def _deflate_with(raw: bytes, wbits: int) -> bytes:
    compressor = zlib.compressobj(6, zlib.DEFLATED, wbits)
    return compressor.compress(raw) + compressor.flush()


def _inflate(raw: bytes, wbits: int, limit: int = MAX_OUTPUT) -> bytes:
    """Inflate ``raw`` without ever producing more than ``limit`` bytes."""
    if not raw:
        raise CodecError("nothing to decompress")
    parts = []
    total = 0
    rest = raw
    while rest:
        stream = zlib.decompressobj(wbits)
        try:
            piece = stream.decompress(rest, limit - total + 1)
        except zlib.error:
            raise CodecError("input is not a valid compressed stream") from None
        total += len(piece)
        if total > limit:
            raise _TooLarge(f"decompressed data exceeds the {limit} byte cap")
        parts.append(piece)
        if not stream.eof:
            raise CodecError("compressed stream is truncated")
        rest = stream.unused_data
        # Only gzip defines concatenated members; other trailing bytes are ignored.
        if wbits != _WBITS_GZIP or not rest.startswith(_GZIP_MAGIC):
            break
    return b"".join(parts)


def _gzip_enc(data: Data) -> bytes:
    packed = bytearray(_deflate_with(to_bytes(data), _WBITS_GZIP))
    packed[9] = 0xFF   # "unknown" OS byte, so output is identical on every platform
    return bytes(packed)


def _gzip_dec(data: Data) -> bytes:
    return _inflate(to_bytes(data), _WBITS_GZIP)


def _zlib_enc(data: Data) -> bytes:
    return _deflate_with(to_bytes(data), _WBITS_ZLIB)


def _zlib_dec(data: Data) -> bytes:
    return _inflate(to_bytes(data), _WBITS_ZLIB)


def _raw_deflate_enc(data: Data) -> bytes:
    return _deflate_with(to_bytes(data), _WBITS_RAW)


def _raw_deflate_dec(data: Data) -> bytes:
    return _inflate(to_bytes(data), _WBITS_RAW)


# --------------------------------------------------------------------------
# Quoted-Printable, Punycode, IDNA
# --------------------------------------------------------------------------

def _qp_enc(data: Data) -> str:
    return quopri.encodestring(to_bytes(data)).decode("ascii")


def _qp_dec(data: Data) -> bytes:
    return quopri.decodestring(to_bytes(data))


def _punycode_enc(data: Data) -> str:
    return _small_text(data, _MAX_NAME_CHARS, "Punycode input").encode("punycode").decode("ascii")


def _punycode_dec(data: Data) -> str:
    text = _small_text(data, _MAX_NAME_CHARS, "Punycode input")
    return text.encode("ascii").decode("punycode")


def _idna_enc(data: Data) -> str:
    return _small_text(data, _MAX_NAME_CHARS, "host name").encode("idna").decode("ascii")


def _idna_dec(data: Data) -> str:
    return _small_text(data, _MAX_NAME_CHARS, "host name").encode("ascii").decode("idna")


# --------------------------------------------------------------------------
# Simple text transforms
# --------------------------------------------------------------------------

_UPPER = bytes(range(65, 91))
_LOWER = bytes(range(97, 123))
_ROT13_TABLE = bytes.maketrans(_UPPER + _LOWER, _UPPER[13:] + _UPPER[:13] + _LOWER[13:] + _LOWER[:13])
_ROT47_SPAN = bytes(range(33, 127))
_ROT47_TABLE = bytes.maketrans(_ROT47_SPAN, _ROT47_SPAN[47:] + _ROT47_SPAN[:47])


def _rot13(data: Data) -> bytes:
    return to_bytes(data).translate(_ROT13_TABLE)


def _rot47(data: Data) -> bytes:
    return to_bytes(data).translate(_ROT47_TABLE)


def _upper(data: Data) -> str:
    return _text(data).upper()


def _lower(data: Data) -> str:
    return _text(data).lower()


def _swapcase(data: Data) -> str:
    return _text(data).swapcase()


def _title(data: Data) -> str:
    return _text(data).title()


def _reverse(data: Data) -> Data:
    """Reverse by character when the input is text, by byte otherwise."""
    if isinstance(data, str):
        return data[::-1]
    raw = to_bytes(data)
    try:
        return raw.decode("utf-8")[::-1]
    except UnicodeDecodeError:
        return raw[::-1]


# --------------------------------------------------------------------------
# JWT split / join (no signature verification, no signing)
# --------------------------------------------------------------------------

def _b64url_segment(segment: str) -> bytes:
    if not _B64URL_BODY_RE.fullmatch(segment) or len(segment) % 4 == 1:
        raise CodecError("JWT segment is not base64url")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _jwt_dec(data: Data) -> str:
    text = _text(data).strip()
    if text[:7].lower() == "bearer ":
        text = text[7:].strip()
    dots = text.count(".")
    if dots == 4:
        raise CodecError("five segments: this looks like an encrypted JWE, which cannot be split into claims")
    if dots != 2:
        raise CodecError("a compact JWT has exactly three dot-separated segments")
    head, body, signature = text.split(".")
    if not head or not _B64URL_BODY_RE.fullmatch(signature):
        raise CodecError("JWT segment is not base64url")
    try:
        header = _loads(_b64url_segment(head).decode("utf-8"))
    except UnicodeDecodeError:
        raise CodecError("JWT header is not UTF-8 JSON") from None
    if not isinstance(header, dict):
        raise CodecError("JWT header is not a JSON object")
    document: dict = {"header": header}
    payload_raw = _b64url_segment(body)
    try:
        document["payload"] = _loads(payload_raw.decode("utf-8"))
    except (CodecError, UnicodeDecodeError):
        # Not JSON: keep it readable under a separate key so re-joining stays exact.
        document["payload_text"] = payload_raw.decode("utf-8", "replace")
    document["signature"] = signature
    return _dumps(document, indent=2)


def _jwt_enc(data: Data) -> str:
    """Re-join a split document. The signature is copied as is; nothing is signed."""
    document = _loads(_text(data))
    if not isinstance(document, dict) or not isinstance(document.get("header"), dict):
        raise CodecError('expected a JSON object with a "header" object')
    if "payload_text" in document:
        if not isinstance(document["payload_text"], str):
            raise CodecError('"payload_text" must be a string')
        payload = to_bytes(document["payload_text"])
    elif "payload" in document:
        payload = _compact(document["payload"]).encode("utf-8", "surrogatepass")
    else:
        raise CodecError('expected a "payload" or "payload_text" member')
    signature = document.get("signature", "")
    if not isinstance(signature, str) or not _B64URL_BODY_RE.fullmatch(signature):
        raise CodecError('"signature" must be a base64url string')
    head = _compact(document["header"]).encode("utf-8", "surrogatepass")
    return ".".join((_b64url_nopad_enc(head), _b64url_nopad_enc(payload), signature))


# --------------------------------------------------------------------------
# Timestamps
# --------------------------------------------------------------------------

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_EPOCH_SECONDS_RE = re.compile(r"(-?)([0-9]{1,12})(?:\.([0-9]{1,9}))?")
_EPOCH_MILLIS_RE = re.compile(r"(-?)([0-9]{1,15})")
_ISO_RE = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2})"
    r"(?:[Tt ]([0-9]{2}:[0-9]{2}(?::[0-9]{2})?)(?:[.,]([0-9]{1,9}))?)?"
    r"([Zz]|[+-][0-9]{2}:?[0-9]{2})?"
)
_ISO_HINT = "expected an ISO 8601 date-time such as 2024-01-31T12:00:00Z"
_RANGE_HINT = "timestamp is outside the supported range (years 0001-9999)"


def _iso_utc(micros: int) -> str:
    try:
        moment = _EPOCH + timedelta(microseconds=micros)
    except OverflowError:
        raise CodecError(_RANGE_HINT) from None
    if micros % 1000:
        spec = "microseconds"
    elif micros % 1_000_000:
        spec = "milliseconds"
    else:
        spec = "seconds"
    return moment.isoformat(timespec=spec).replace("+00:00", "Z")


def _epoch_seconds_dec(data: Data) -> str:
    match = _EPOCH_SECONDS_RE.fullmatch(_small_text(data, 64, "timestamp"))
    if match is None:
        raise CodecError("expected epoch seconds such as 1700000000")
    sign, whole, fraction = match.groups()
    micros = int(whole) * 1_000_000 + int(((fraction or "") + "000000")[:6])
    return _iso_utc(-micros if sign else micros)


def _epoch_millis_dec(data: Data) -> str:
    match = _EPOCH_MILLIS_RE.fullmatch(_small_text(data, 64, "timestamp"))
    if match is None:
        raise CodecError("expected epoch milliseconds such as 1700000000000")
    millis = int(match.group(2)) * 1000
    text = _iso_utc(-millis if match.group(1) else millis)
    # Always show milliseconds so the two epoch codecs are easy to tell apart.
    return text if "." in text else text[:-1] + ".000Z"


def _parse_iso(data: Data) -> timedelta:
    match = _ISO_RE.fullmatch(_small_text(data, 64, "timestamp"))
    if match is None:
        raise CodecError(_ISO_HINT)
    date, clock, fraction, zone = match.groups()
    clock = clock or "00:00"
    if len(clock) == 5:
        clock += ":00"
    micros = ((fraction or "") + "000000")[:6]
    zone = "+00:00" if zone in (None, "Z", "z") else zone
    if ":" not in zone:
        zone = zone[:3] + ":" + zone[3:]
    try:
        moment = datetime.fromisoformat(f"{date}T{clock}.{micros}{zone}")
        return moment - _EPOCH
    except (ValueError, OverflowError):
        raise CodecError(_ISO_HINT) from None


def _epoch_seconds_enc(data: Data) -> str:
    return str(_parse_iso(data) // timedelta(seconds=1))


def _epoch_millis_enc(data: Data) -> str:
    return str(_parse_iso(data) // timedelta(milliseconds=1))


# --------------------------------------------------------------------------
# Query strings and JSON
# --------------------------------------------------------------------------

def _query_to_json(data: Data) -> str:
    """Repeated names become arrays; blank values are kept."""
    text = _text(data).strip()
    if text.startswith("?"):
        text = text[1:]
    try:
        pairs = parse_qsl(text, keep_blank_values=True, max_num_fields=_MAX_QUERY_FIELDS)
    except ValueError:
        raise CodecError(f"query string has more than {_MAX_QUERY_FIELDS} fields") from None
    result: dict = {}
    for name, value in pairs:
        if name not in result:
            result[name] = value
        elif isinstance(result[name], list):
            result[name].append(value)
        else:
            result[name] = [result[name], value]
    return _dumps(result, indent=2)


def _query_scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return _compact(value)   # true/false, numbers, nested containers


def _json_to_query(data: Data) -> str:
    document = _loads(_text(data))
    if not isinstance(document, dict):
        raise CodecError("expected a JSON object of query parameters")
    pairs = []
    for name, value in document.items():
        for item in (value if isinstance(value, list) else [value]):
            pairs.append((name, _query_scalar(item)))
    return urlencode(pairs, errors="surrogatepass")


def _json_pretty(data: Data, indent: int = 2, sort_keys: bool = False) -> str:
    if isinstance(indent, bool) or not isinstance(indent, int) or not 0 <= indent <= 8:
        raise CodecError("indent must be an integer between 0 and 8")
    return _dumps(_loads(_text(data)), indent=indent, sort_keys=bool(sort_keys))


def _json_minify(data: Data, sort_keys: bool = False, **_: Any) -> str:
    return _dumps(_loads(_text(data)), separators=(",", ":"), sort_keys=bool(sort_keys))


# --------------------------------------------------------------------------
# One-way digests and statistics
# --------------------------------------------------------------------------

_HMAC_ALGORITHMS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")


def _digest(name: str) -> Callable[[Data], str]:
    def run(data: Data) -> str:
        return hashlib.new(name, to_bytes(data), usedforsecurity=False).hexdigest()
    return run


def _crc32(data: Data) -> str:
    return f"{zlib.crc32(to_bytes(data)) & 0xFFFFFFFF:08x}"


def _hmac_enc(data: Data, key: Optional[Data] = None, algorithm: str = "sha256") -> str:
    if not isinstance(key, (bytes, bytearray, str)) or not key:
        raise CodecError("hmac needs a non-empty key parameter")
    key_bytes = to_bytes(key)
    if len(key_bytes) > _MAX_KEY_BYTES:
        raise CodecError(f"hmac key is limited to {_MAX_KEY_BYTES} bytes")
    name = str(algorithm).lower().replace("-", "")
    if name not in _HMAC_ALGORITHMS:
        raise CodecError("hmac algorithm must be one of " + ", ".join(_HMAC_ALGORITHMS))
    return _hmac.new(key_bytes, to_bytes(data), name).hexdigest()


_PRINTABLE_ASCII = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def _stats(data: Data) -> str:
    raw = to_bytes(data)
    try:
        text: Optional[str] = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    counts = Counter(raw)
    size = len(raw)
    entropy = -sum(n / size * math.log2(n / size) for n in counts.values()) if size else 0.0
    printable = sum(n for value, n in counts.items() if value in _PRINTABLE_ASCII)
    info = {
        "bytes": size,
        "characters": len(text) if text is not None else None,
        "lines": (text.count("\n") + 1 if text else 0) if text is not None else None,
        "words": len(text.split()) if text is not None else None,
        "utf8": text is not None,
        "ascii": raw.isascii(),
        "distinct_bytes": len(counts),
        "null_bytes": counts.get(0, 0),
        "printable_ascii_ratio": round(printable / size, 4) if size else 0.0,
        "entropy_bits_per_byte": round(entropy, 4),
    }
    return json.dumps(info, indent=2, sort_keys=True)


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Codec:
    """One Decoder operation. ``decode`` is ``None`` for one-way operations."""

    id: str
    title: str
    category: str
    encode: Callable[..., Data]
    decode: Optional[Callable[..., Data]] = None
    description: str = ""
    params: tuple = ()            # names of optional keyword parameters

    @property
    def reversible(self) -> bool:
        return self.decode is not None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "reversible": self.reversible,
            "description": self.description,
            "params": list(self.params),
        }


CODECS: dict = {}


def _register(codec_id: str, title: str, category: str, encode: Callable[..., Data],
              decode: Optional[Callable[..., Data]], description: str, params: tuple = ()) -> None:
    if codec_id in CODECS:
        raise RuntimeError(f"duplicate codec id {codec_id}")
    CODECS[codec_id] = Codec(codec_id, title, category, encode, decode, description, params)


_register("url_component", "URL encode (component)", "url", _url_component_enc, _url_dec,
          "Percent-encode everything except RFC 3986 unreserved characters.")
_register("url_full", "URL encode (whole URL)", "url", _url_full_enc, _url_dec,
          "Percent-encode like encodeURI: reserved delimiters such as / ? & = stay literal.")
_register("url_all", "URL encode (every character)", "url", _url_all_enc, _url_dec,
          "Percent-encode every byte, including letters and digits.")
_register("url_form", "URL encode (form, + for space)", "url", _url_form_enc, _url_form_dec,
          "application/x-www-form-urlencoded style: space becomes +, and + decodes to space.")
_register("url_double", "URL encode (double)", "url", _url_double_enc, _url_double_dec,
          "Component encoding applied twice (%2F becomes %252F); decode removes two layers.")

_register("html_named", "HTML entities (named)", "html", _html_named_enc, _html_dec,
          "Escape & < > quotes and use named entities for non-ASCII characters that have one. "
          "Decoding resolves any entity form and tolerates missing semicolons.")
_register("html_decimal", "HTML entities (decimal)", "html", _html_decimal_enc, _html_dec,
          "Every character as a decimal reference such as &#60;.")
_register("html_hex", "HTML entities (hex)", "html", _html_hex_enc, _html_dec,
          "Every character as a hexadecimal reference such as &#x3C;.")

_register("base64", "Base64", "base", _b64_enc, _b64_dec,
          "Standard alphabet with padding. Decoding accepts either alphabet, missing padding and whitespace.")
_register("base64_nopad", "Base64 (no padding)", "base", _b64_nopad_enc, _b64_dec,
          "Standard alphabet without trailing = padding.")
_register("base64url", "Base64 URL-safe", "base", _b64url_enc, _b64_dec,
          "URL-safe alphabet (- and _) with padding.")
_register("base64url_nopad", "Base64 URL-safe (no padding)", "base", _b64url_nopad_enc, _b64_dec,
          "URL-safe alphabet without padding, as used in JWT segments.")
_register("base32", "Base32", "base", _b32_enc, _b32_dec,
          "RFC 4648 Base32. Decoding ignores case, whitespace and missing padding.")
_register("base32hex", "Base32 (extended hex)", "base", _b32hex_enc, _b32hex_dec,
          "RFC 4648 Base32 with the 0-9A-V alphabet.")
_register("base58", "Base58 (Bitcoin)", "base", _b58_enc, _b58_dec,
          "Bitcoin alphabet, no checksum. Limited to small inputs because the conversion is quadratic.")
_register("base85", "Base85 (RFC 1924)", "base", _b85_enc, _b85_dec,
          "The git/RFC 1924 Base85 alphabet.")
_register("ascii85", "Ascii85 (Adobe)", "base", _a85_enc, _a85_dec,
          "Ascii85; set adobe=true to add the <~ ~> frame. Decoding accepts both.", ("adobe",))

_register("hex", "Hex", "hex", _hex_enc, _hex_dec,
          "Plain hexadecimal. Every hex decoder also strips 0x, \\x, whitespace and : , ; - separators.",
          ("upper",))
_register("hex_0x", "Hex (0x prefix)", "hex", _hex_0x_enc, _hex_dec,
          "One 0x prefix followed by all digits.", ("upper",))
_register("hex_escaped", "Hex (\\x escaped)", "hex", _hex_escaped_enc, _hex_dec,
          "Each byte as \\xNN.", ("upper",))
_register("hex_spaced", "Hex (space separated)", "hex", _hex_spaced_enc, _hex_dec,
          "Byte pairs separated by spaces.", ("upper",))
_register("hex_colon", "Hex (colon separated)", "hex", _hex_colon_enc, _hex_dec,
          "Byte pairs separated by colons.", ("upper",))
_register("hex_c_array", "Hex (0xNN list)", "hex", _hex_c_enc, _hex_dec,
          "Each byte as 0xNN separated by commas, as in a C array.", ("upper",))
_register("binary", "Binary string", "numeric", _binary_enc, _binary_dec,
          "Bytes as 8-bit groups of 0 and 1.")
_register("octal", "Octal string", "numeric", _octal_enc, _octal_dec,
          "Bytes as three-digit octal groups.")
_register("decimal", "Decimal byte list", "numeric", _decimal_enc, _decimal_dec,
          "Bytes as decimal numbers 0-255 separated by spaces or commas.")

_register("js_unicode", "JavaScript \\uXXXX", "escape", _js_unicode_enc, _js_dec,
          "Every UTF-16 code unit as \\uXXXX. Decoding resolves all JavaScript escape forms.")
_register("js_codepoint", "JavaScript \\u{...}", "escape", _js_codepoint_enc, _js_dec,
          "Every character as an ES2015 code point escape.")
_register("js_hex", "JavaScript \\xXX", "escape", _js_hex_enc, _js_dec,
          "Characters below U+0100 as \\xXX, the rest as \\uXXXX.")
_register("js_octal", "JavaScript octal", "escape", _js_octal_enc, _js_dec,
          "Characters below U+0100 as legacy three-digit octal escapes, the rest as \\uXXXX.")
_register("json_string", "JSON string", "escape", _json_string_enc, _json_string_dec,
          "Quote and escape text as a JSON string literal; decoding accepts a missing pair of quotes.",
          ("ensure_ascii",))

_register("nfc", "Unicode NFC", "unicode", _normaliser("NFC"), None,
          "Canonical composition.")
_register("nfd", "Unicode NFD", "unicode", _normaliser("NFD"), None,
          "Canonical decomposition.")
_register("nfkc", "Unicode NFKC", "unicode", _normaliser("NFKC"), None,
          "Compatibility composition (folds full-width and ligature forms).")
_register("nfkd", "Unicode NFKD", "unicode", _normaliser("NFKD"), None,
          "Compatibility decomposition.")
_register("codepoints", "Code point listing", "unicode", _codepoints_enc, _codepoints_dec,
          "List characters as U+XXXX; decoding turns such a list back into text.")
_register("utf16le", "UTF-16LE", "unicode", _utf16le_enc, _utf16le_dec,
          "Text to UTF-16 little-endian bytes and back.")
_register("utf16be", "UTF-16BE", "unicode", _utf16be_enc, _utf16be_dec,
          "Text to UTF-16 big-endian bytes and back.")
_register("utf7", "UTF-7", "unicode", _utf7_enc, _utf7_dec,
          "Text to UTF-7 (+...- shifted sequences) and back.")

_register("gzip", "Gzip", "compression", _gzip_enc, _gzip_dec,
          "Gzip with a zeroed timestamp. Decompression is capped at MAX_OUTPUT bytes.")
_register("zlib", "Zlib", "compression", _zlib_enc, _zlib_dec,
          "Zlib stream (deflate with header and checksum). Decompression is capped.")
_register("deflate", "Raw deflate", "compression", _raw_deflate_enc, _raw_deflate_dec,
          "Headerless deflate stream. Decompression is capped.")

_register("quoted_printable", "Quoted-Printable", "mime", _qp_enc, _qp_dec,
          "MIME Quoted-Printable (=XX with soft line breaks).")
_register("punycode", "Punycode (label)", "mime", _punycode_enc, _punycode_dec,
          "Raw RFC 3492 Punycode of a single label, without the xn-- prefix.")
_register("idna", "IDNA host name", "mime", _idna_enc, _idna_dec,
          "Internationalised host name to its xn-- ASCII form and back (IDNA 2003 rules).")

_register("rot13", "ROT13", "text", _rot13, _rot13,
          "Rotate ASCII letters by 13; applying it twice restores the input.")
_register("rot47", "ROT47", "text", _rot47, _rot47,
          "Rotate printable ASCII by 47; applying it twice restores the input.")
_register("upper", "Upper case", "text", _upper, None, "Convert to upper case.")
_register("lower", "Lower case", "text", _lower, None, "Convert to lower case.")
_register("swapcase", "Swap case", "text", _swapcase, None, "Swap upper and lower case.")
_register("title", "Title case", "text", _title, None, "Capitalise each word.")
_register("reverse", "Reverse", "text", _reverse, _reverse,
          "Reverse characters (or bytes when the input is not text).")

_register("jwt", "JWT split / join", "token", _jwt_enc, _jwt_dec,
          "Decode shows header and payload as JSON with the signature left as is. Encode re-joins "
          "such a document. The signature is never verified and never created.")

_register("epoch_seconds", "Epoch seconds", "time", _epoch_seconds_enc, _epoch_seconds_dec,
          "Decode turns Unix seconds into ISO 8601 UTC; encode turns an ISO 8601 date-time into Unix seconds.")
_register("epoch_millis", "Epoch milliseconds", "time", _epoch_millis_enc, _epoch_millis_dec,
          "Decode turns Unix milliseconds into ISO 8601 UTC; encode does the reverse.")

_register("query_to_json", "Query string to JSON", "structured", _query_to_json, _json_to_query,
          "Parse a query string into a JSON object; repeated names become arrays.")
_register("json_to_query", "JSON to query string", "structured", _json_to_query, _query_to_json,
          "Serialise a JSON object as a query string; arrays repeat the name.")
_register("json_pretty", "JSON pretty-print", "structured", _json_pretty, _json_minify,
          "Re-indent JSON; decode minifies.", ("indent", "sort_keys"))
_register("json_minify", "JSON minify", "structured", _json_minify, _json_pretty,
          "Remove insignificant JSON whitespace; decode pretty-prints.", ("indent", "sort_keys"))

_register("md5", "MD5", "hash", _digest("md5"), None, "MD5 digest as hex (one-way).")
_register("sha1", "SHA-1", "hash", _digest("sha1"), None, "SHA-1 digest as hex (one-way).")
_register("sha256", "SHA-256", "hash", _digest("sha256"), None, "SHA-256 digest as hex (one-way).")
_register("sha512", "SHA-512", "hash", _digest("sha512"), None, "SHA-512 digest as hex (one-way).")
_register("crc32", "CRC-32", "hash", _crc32, None, "CRC-32 checksum as eight hex digits (one-way).")
_register("hmac", "HMAC", "hash", _hmac_enc, None,
          "Keyed digest as hex (one-way). Needs key; algorithm defaults to sha256.", ("key", "algorithm"))

_register("stats", "Length and byte statistics", "info", _stats, None,
          "Sizes, line and word counts, distinct bytes and Shannon entropy as JSON.")


def list_codecs(category: Optional[str] = None) -> list:
    """Registered codecs in registration order, optionally limited to one category."""
    return [codec for codec in CODECS.values() if category is None or codec.category == category]


# --------------------------------------------------------------------------
# apply / chain
# --------------------------------------------------------------------------

# What a codec may raise on bad input; anything else is a real bug and should surface.
_INPUT_ERRORS = (ValueError, TypeError, LookupError, ArithmeticError, RecursionError, zlib.error)


def _check_data(data: Any) -> Data:
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, (bytes, str)):
        raise CodecError("data must be bytes or str")
    return data


def apply(codec_id: str, data: Data, *, direction: str = "encode", **params: Any) -> Data:
    """Run one codec in one direction.

    Returns ``str`` for text results. Byte results come back as ``str`` when
    they are valid UTF-8 and as ``bytes`` otherwise. Raises ``CodecError`` for
    an unknown codec or parameter, a one-way codec asked to decode, invalid
    input, and input or output beyond ``MAX_INPUT`` / ``MAX_OUTPUT``.
    """
    codec = CODECS.get(codec_id) if isinstance(codec_id, str) else None
    if codec is None:
        raise CodecError("unknown codec id " + clip(repr(codec_id), 48))
    if direction not in ("encode", "decode"):
        raise CodecError('direction must be "encode" or "decode"', codec_id=codec.id)
    function = codec.encode if direction == "encode" else codec.decode
    if function is None:
        raise CodecError(f"{codec.id} is one-way and cannot be decoded", codec_id=codec.id, direction=direction)
    data = _check_data(data)
    if len(data) > MAX_INPUT:
        raise CodecError(f"input exceeds the {MAX_INPUT} character/byte cap", codec_id=codec.id, direction=direction)
    unknown = sorted(str(name) for name in params if name not in codec.params)
    if unknown:
        raise CodecError(f"{codec.id} does not take parameter " + clip(", ".join(unknown), 80),
                         codec_id=codec.id, direction=direction)
    try:
        result = function(data, **params)
    except CodecError as exc:
        raise CodecError(f"{codec.id} {direction}: {exc}", codec_id=codec.id, direction=direction) from None
    except _INPUT_ERRORS:
        # The original message may quote the input, so it is not passed on.
        raise CodecError(f"{codec.id} {direction}: input is not valid for this operation",
                         codec_id=codec.id, direction=direction) from None
    if len(result) > MAX_OUTPUT:
        raise CodecError(f"{codec.id} {direction}: output exceeds the {MAX_OUTPUT} character/byte cap",
                         codec_id=codec.id, direction=direction)
    return _normalise(result)


def _render(value: Optional[Data], limit: int) -> Optional[dict]:
    """Serialisable view of a value, cut to ``limit`` characters."""
    if value is None:
        return None
    limit = max(int(limit), 0)
    view = {
        "type": "bytes" if isinstance(value, bytes) else "text",
        "size": len(value),
        "text": bound(value, limit),
        "truncated": len(value) > limit,
    }
    if isinstance(value, bytes):
        view["hex"] = value[:limit // 2].hex()
    return view


def _public_params(params: Mapping) -> dict:
    """Parameters as they may be shown and stored: secrets masked, values clipped."""
    shown = {}
    for name in sorted(params, key=str):
        value = params[name]
        if str(name).lower() in _SECRET_PARAMS:
            shown[str(name)] = redact(to_text(value) if isinstance(value, (bytes, bytearray, str)) else value)
        elif isinstance(value, (bool, int)) or value is None:
            shown[str(name)] = value
        else:
            shown[str(name)] = clip(value, 80)
    return shown


@dataclass(frozen=True)
class ChainStep:
    """One executed pipeline step with its intermediate output."""

    index: int
    codec_id: str
    direction: str
    params: dict                   # display copy; secret parameters are already redacted
    ok: bool
    output: Optional[Data] = None  # None when the step failed
    error: str = ""
    input_size: int = 0
    reasons: tuple = ()            # why smart_decode picked this step

    def to_dict(self, preview_chars: int = DEFAULT_PREVIEW_CHARS) -> dict:
        return {
            "index": self.index,
            "codec_id": self.codec_id,
            "direction": self.direction,
            "params": dict(self.params),
            "ok": self.ok,
            "error": self.error,
            "input_size": self.input_size,
            "output": _render(self.output, preview_chars),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ChainResult:
    """Outcome of ``chain`` or ``smart_decode``.

    ``output`` is the last successful value (the input when no step ran).
    ``stopped`` says why processing ended: ``completed`` or ``error`` for a
    chain; ``json``, ``plain-text``, ``binary``, ``unchanged``, ``loop``,
    ``decode-failed``, ``layer-cap`` or ``size-cap`` for smart decode.
    """

    input: Data
    output: Data
    steps: tuple = ()
    ok: bool = True
    error: str = ""
    stopped: str = "completed"

    def to_dict(self, preview_chars: int = DEFAULT_PREVIEW_CHARS) -> dict:
        """Steps and input are previews; the final output is given in full."""
        return {
            "ok": self.ok,
            "error": self.error,
            "stopped": self.stopped,
            "layers": sum(1 for step in self.steps if step.ok),
            "input": _render(self.input, preview_chars),
            "output": _render(self.output, MAX_OUTPUT),
            "steps": [step.to_dict(preview_chars) for step in self.steps],
        }


def _parse_step(spec: Any) -> tuple:
    """Normalise a step spec to ``(codec_id, direction, params)``."""
    direction: Any = "encode"
    params: Any = {}
    if isinstance(spec, str):
        codec_id, _, tail = spec.partition(":")
        direction = tail or "encode"
    elif isinstance(spec, Mapping):
        codec_id = spec.get("codec", spec.get("id"))
        direction = spec.get("direction", "encode")
        params = spec.get("params") or {}
    elif isinstance(spec, (tuple, list)) and 1 <= len(spec) <= 3:
        codec_id = spec[0]
        if len(spec) > 1:
            direction = spec[1]
        if len(spec) > 2:
            params = spec[2] or {}
    else:
        raise CodecError("a chain step must be a codec id, a (codec, direction[, params]) tuple or a mapping")
    if not isinstance(codec_id, str) or codec_id not in CODECS:
        raise CodecError("unknown codec id in chain step: " + clip(repr(codec_id), 48))
    if direction not in ("encode", "decode"):
        raise CodecError(f'chain step {codec_id}: direction must be "encode" or "decode"')
    if not isinstance(params, Mapping) or not all(isinstance(name, str) for name in params):
        raise CodecError(f"chain step {codec_id}: params must be a mapping with string keys")
    return codec_id, direction, dict(params)


def chain(data: Data, steps: Iterable[Any]) -> ChainResult:
    """Run ``steps`` in order, recording every intermediate output.

    A step is ``"codec"``, ``"codec:decode"``, ``(codec, direction[, params])``
    or ``{"codec": ..., "direction": ..., "params": {...}}``. Malformed specs
    and more than ``MAX_CHAIN_STEPS`` steps raise ``CodecError`` before
    anything runs. A step that fails on its input does not raise: it is
    recorded with its error, the chain stops, and ``ok`` is ``False``.
    """
    data = _check_data(data)
    if isinstance(steps, (str, bytes, Mapping)):
        raise CodecError("steps must be a sequence of step specifications")
    try:
        specs = list(steps)
    except TypeError:
        raise CodecError("steps must be a sequence of step specifications") from None
    if len(specs) > MAX_CHAIN_STEPS:
        raise CodecError(f"a chain is limited to {MAX_CHAIN_STEPS} steps")
    plan = [_parse_step(spec) for spec in specs]
    current = data
    done = []
    for index, (codec_id, direction, params) in enumerate(plan):
        shown = _public_params(params)
        try:
            output = apply(codec_id, current, direction=direction, **params)
        except CodecError as exc:
            done.append(ChainStep(index, codec_id, direction, shown, False, None, str(exc), len(current)))
            return ChainResult(data, current, tuple(done), False, str(exc), "error")
        done.append(ChainStep(index, codec_id, direction, shown, True, output, "", len(current)))
        current = output
    return ChainResult(data, current, tuple(done), True, "", "completed")


# --------------------------------------------------------------------------
# Hash identification (format only)
# --------------------------------------------------------------------------

_CRYPT64 = r"[./A-Za-z0-9]"
_B64ISH = r"[A-Za-z0-9+/]"
_HEX_DIGEST_NAMES = {
    8: ("CRC-32", "Adler-32"),
    16: ("MySQL 3.23 (OLD_PASSWORD)", "CRC-64"),
    32: ("MD5", "NTLM", "MD4"),
    40: ("SHA-1", "RIPEMD-160"),
    56: ("SHA-224", "SHA3-224"),
    64: ("SHA-256", "SHA3-256", "BLAKE2s-256"),
    96: ("SHA-384", "SHA3-384"),
    128: ("SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"),
}
_HEX_DIGEST_RE = re.compile(r"[0-9A-Fa-f]{8,128}")
_ARGON2_TAIL = (
    r"\$(?:v=[0-9]{1,3}\$)?m=[0-9]{1,10},t=[0-9]{1,10},p=[0-9]{1,5}"
    r"\$" + _B64ISH + r"{4,128}\$" + _B64ISH + r"{8,256}"
)
# Structured formats: (pattern, candidate names). Matched with fullmatch.
_HASH_FORMATS = tuple((re.compile(pattern), names) for pattern, names in (
    (r"\$2[abxy]?\$[0-9]{2}\$" + _CRYPT64 + r"{53}", ("bcrypt",)),
    (r"\$argon2id" + _ARGON2_TAIL, ("Argon2id",)),
    (r"\$argon2i" + _ARGON2_TAIL, ("Argon2i",)),
    (r"\$argon2d" + _ARGON2_TAIL, ("Argon2d",)),
    (r"\$1\$" + _CRYPT64 + r"{1,8}\$" + _CRYPT64 + r"{22}", ("md5crypt",)),
    (r"\$apr1\$" + _CRYPT64 + r"{1,8}\$" + _CRYPT64 + r"{22}", ("Apache apr1 MD5",)),
    (r"\$5\$(?:rounds=[0-9]{1,9}\$)?" + _CRYPT64 + r"{1,16}\$" + _CRYPT64 + r"{43}", ("sha256crypt",)),
    (r"\$6\$(?:rounds=[0-9]{1,9}\$)?" + _CRYPT64 + r"{1,16}\$" + _CRYPT64 + r"{86}", ("sha512crypt",)),
    (r"\$y\$" + _CRYPT64 + r"{1,8}\$" + _CRYPT64 + r"{1,86}\$" + _CRYPT64 + r"{43}", ("yescrypt",)),
    (r"\$[PH]\$" + _CRYPT64 + r"{31}", ("phpass (WordPress, phpBB)",)),
    (r"\$pbkdf2(?:-sha(?:1|256|512))?\$[0-9]{1,9}\$" + _CRYPT64 + r"{1,128}\$" + _CRYPT64 + r"{20,128}",
     ("PBKDF2 (passlib)",)),
    (r"pbkdf2_sha256\$[0-9]{1,9}\$[A-Za-z0-9+/=]{1,64}\$[A-Za-z0-9+/=]{20,128}", ("Django PBKDF2-SHA256",)),
    (r"\$scrypt\$[!-~]{16,512}", ("scrypt",)),
    (r"\{SSHA\}" + _B64ISH + r"{27,128}={0,2}", ("LDAP SSHA",)),
    (r"\{SHA\}" + _B64ISH + r"{27}=", ("LDAP SHA-1",)),
    (r"\*[0-9A-Fa-f]{40}", ("MySQL 4.1+ (mysql_native_password)",)),
    (r"[0-9A-Fa-f]{32}:[0-9A-Fa-f]{32}", ("LM:NTLM pair",)),
))


def identify_hash(value: Data) -> list:
    """Candidate hash formats for ``value`` by length and prefix only.

    Returns names such as ``"MD5"``, ``"NTLM"``, ``"SHA-256"``, ``"bcrypt"`` or
    ``"Argon2id"``, most common first, or an empty list. A match means "has
    this shape", not "is this hash"; nothing is computed or cracked.
    """
    if not isinstance(value, (bytes, bytearray, str)) or len(value) > _MAX_HASH_CHARS:
        return []
    text = to_text(value).strip()
    if not text:
        return []
    names: list = []
    for pattern, candidates in _HASH_FORMATS:
        if pattern.fullmatch(text):
            names.extend(name for name in candidates if name not in names)
    if _HEX_DIGEST_RE.fullmatch(text):
        names.extend(name for name in _HEX_DIGEST_NAMES.get(len(text), ()) if name not in names)
    return names


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Guess:
    """One plausible reading of a value.

    ``kind`` is the codec id, or ``"hash"`` for a one-way digest shape.
    ``codec_id``/``direction`` say which ``apply`` call would act on the guess
    (both empty for ``hash``). ``reasons`` never quote the analysed value.
    """

    kind: str
    confidence: float
    reasons: tuple = ()
    codec_id: str = ""
    direction: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "confidence": round(self.confidence, 2),
            "reasons": list(self.reasons),
            "codec_id": self.codec_id,
            "direction": self.direction,
        }


_MAGIC = (
    (_GZIP_MAGIC, "gzip"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF8", "GIF"),
    (b"PK\x03\x04", "ZIP"),
    (b"%PDF-", "PDF"),
    (b"\x7fELF", "ELF"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\xac\xed\x00\x05", "Java serialisation"),
    (b"\x00\x01\x00\x00\x00\xff\xff\xff\xff", ".NET BinaryFormatter"),
)

_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_JS_DETECT_RE = re.compile(r"\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}|\\x[0-9A-Fa-f]{2}")
_JS_OCTAL_DETECT_RE = re.compile(r"\\[0-3][0-7]{2}")
_QP_RE = re.compile(r"=([0-9A-F]{2})")
_QP_SOFT_RE = re.compile(r"=\r?\n")
_JWT_RE = re.compile(r"(?:[Bb]earer\s{1,4})?([A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]{2,})\.[A-Za-z0-9_-]*")
_B64_STD_DETECT_RE = re.compile(r"[A-Za-z0-9+/]{6,}={0,2}")
_B64_URL_DETECT_RE = re.compile(r"[A-Za-z0-9_-]{6,}={0,2}")
_B32_DETECT_RE = re.compile(r"[A-Z2-7]{8,}={0,6}")
_B58_DETECT_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{24,512}")
_A85_DETECT_RE = re.compile(r"<~[!-uz\s]*~>")
_HEX_PLAIN_DETECT_RE = re.compile(r"[0-9A-Fa-f]{6,}")
_HEX_0X_DETECT_RE = re.compile(r"0[xX][0-9A-Fa-f]{4,}")
_HEX_ESC_DETECT_RE = re.compile(r"(?:\\[xX][0-9A-Fa-f]{2}){2,}")
_HEX_SPACED_DETECT_RE = re.compile(r"[0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2}){3,}")
_HEX_COLON_DETECT_RE = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){3,}")
_HEX_C_DETECT_RE = re.compile(r"0[xX][0-9A-Fa-f]{2}(?:,\s?0[xX][0-9A-Fa-f]{2}){1,}")
_BIN_DETECT_RE = re.compile(r"[01]{8}(?:\s?[01]{8})+")
_OCT_DETECT_RE = re.compile(r"[0-3][0-7]{2}(?: [0-3][0-7]{2}){3,}")
_DEC_DETECT_RE = re.compile(r"[0-9]{1,3}(?:(?:, ?| )[0-9]{1,3}){3,}")
_HOST_RE = re.compile(r"[A-Za-z0-9.-]{5,253}")
_DIGITS_10_RE = re.compile(r"[0-9]{10}(?:\.[0-9]{1,6})?")
_DIGITS_13_RE = re.compile(r"[0-9]{13}")
_DIGEST_HEX_LENGTHS = frozenset(length for length in _HEX_DIGEST_NAMES if length >= 32)
# 2000-01-01 .. 2100-01-01: outside this window a number is probably not a timestamp.
_EPOCH_MIN, _EPOCH_MAX = 946_684_800, 4_102_444_800


def _zlib_header(raw: bytes) -> bool:
    return len(raw) >= 8 and raw[0] == 0x78 and ((raw[0] << 8) | raw[1]) % 31 == 0


def _stream_ok(raw: bytes, wbits: int) -> bool:
    """True when ``raw`` inflates (a stream that only hits the trial cap still counts)."""
    try:
        _inflate(raw, wbits, _TRIAL_INFLATE_BYTES)
    except _TooLarge:
        return True
    except CodecError:
        return False
    return True


def _is_readable(raw: bytes, min_len: int = 3) -> bool:
    """True when ``raw`` is UTF-8 whose leading characters are printable."""
    if len(raw) < min_len:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    sample = text[:4096]
    good = sum(1 for char in sample if char.isprintable() or char in "\t\n\r")
    return good * 100 >= len(sample) * 95


def _utf16_shape(raw: bytes) -> Optional[tuple]:
    """``(codec_id, confidence, reason)`` when ``raw`` looks like UTF-16 text."""
    if len(raw) < 8 or len(raw) % 2:
        return None
    guess = None
    if raw.startswith(b"\xff\xfe"):
        guess = ("utf16le", 0.95, "starts with a UTF-16 little-endian byte order mark")
    elif raw.startswith(b"\xfe\xff"):
        guess = ("utf16be", 0.95, "starts with a UTF-16 big-endian byte order mark")
    else:
        sample = raw[:4096]
        half = len(sample) // 2
        even_zero = sample[0::2].count(0)
        odd_zero = sample[1::2].count(0)
        if odd_zero * 10 >= half * 9 and even_zero * 10 <= half:
            guess = ("utf16le", 0.8, "every second byte is NUL, as in UTF-16LE text")
        elif even_zero * 10 >= half * 9 and odd_zero * 10 <= half:
            guess = ("utf16be", 0.8, "every other byte is NUL, as in UTF-16BE text")
    if guess is None:
        return None
    try:
        text = raw.decode("utf-16-le" if guess[0] == "utf16le" else "utf-16-be")
    except UnicodeDecodeError:
        return None
    sample = text.lstrip("\ufeff")[:2048]
    if len(sample) < 4 or not all(char.isprintable() or char in "\t\n\r" for char in sample):
        return None
    return guess


def _payload_kind(raw: bytes, min_len: int = 3) -> tuple:
    """Classify decoded bytes: ``("text", "")``, ``("magic", name)`` or ``("binary", "")``."""
    for magic, name in _MAGIC:
        if raw.startswith(magic):
            return "magic", name
    # Two header bytes are weak evidence on their own, so the stream must also inflate.
    if _zlib_header(raw) and _stream_ok(raw, _WBITS_ZLIB):
        return "magic", "zlib"
    if _is_readable(raw, min_len):
        return "text", ""
    if _utf16_shape(raw) is not None:
        return "magic", "UTF-16 text"
    return "binary", ""


def _score(raw: bytes, text: float, magic: float, binary: float, min_len: int = 3) -> tuple:
    kind, name = _payload_kind(raw, min_len)
    if kind == "text":
        return text, "decodes to readable text", kind
    if kind == "magic":
        return magic, f"decoded bytes start like {name} data", kind
    return binary, "decodes to bytes that are not readable text", kind


def _add(found: list, kind: str, confidence: float, reasons: Iterable[str],
         codec_id: Optional[str] = None, direction: str = "decode") -> None:
    if confidence >= _MIN_REPORTED_CONFIDENCE:
        found.append(Guess(kind, round(min(confidence, 0.99), 2), tuple(reasons),
                           kind if codec_id is None else codec_id, direction))


def _try(function: Callable[[Data], Data], text: Data) -> Optional[bytes]:
    try:
        return to_bytes(function(text))
    except (CodecError, *_INPUT_ERRORS):
        return None


def _detect_jwt(text: str, found: list) -> None:
    match = _JWT_RE.fullmatch(text)
    if match is None:
        return
    head = _try(_b64url_segment, match.group(1))
    if head is None:
        return
    try:
        header = _loads(head.decode("utf-8"))
    except (CodecError, UnicodeDecodeError):
        return
    if not isinstance(header, dict):
        return
    reasons = ["three dot-separated base64url segments", "first segment is a JSON object"]
    if "alg" in header:
        reasons.append("header declares alg " + clip(header["alg"], 24))
        _add(found, "jwt", 0.98, reasons)
    else:
        _add(found, "jwt", 0.7, reasons + ["header has no alg member"])


def _is_json_document(value: Data) -> bool:
    try:
        text = _text(value).strip()
    except CodecError:
        return False
    if len(text) < 2 or text[0] not in "{[" or text[-1] not in "}]":
        return False
    try:
        return isinstance(_loads(text), (dict, list))
    except CodecError:
        return False


def _detect_json(text: str, found: list) -> None:
    if _is_json_document(text):
        _add(found, "json", 0.95, ["parses as a JSON object or array"], "json_pretty", "encode")
    elif len(text) >= 2 and text[0] == '"' == text[-1]:
        try:
            value = _loads(text)
        except CodecError:
            return
        if isinstance(value, str):
            if "\\" in text:
                _add(found, "json_string", 0.9, ["quoted JSON string with escape sequences"])
            else:
                _add(found, "json_string", 0.4, ["quoted JSON string without escapes"])


def _detect_url(text: str, found: list) -> None:
    total = text.count("%")
    if not total:
        return
    valid = len(_PCT_RE.findall(text))
    if not valid:
        return
    invalid = total - valid
    reasons = [f"{valid} percent-encoded byte(s)"]
    if invalid:
        confidence = 0.5 if valid > invalid else 0.3
        reasons.append(f"{invalid} percent sign(s) not followed by two hex digits")
    else:
        confidence = 0.9 if valid >= 2 else 0.8
    if "%25" in text:
        reasons.append("contains %25, so another encoded layer may be underneath")
    _add(found, "url_component", confidence, reasons)
    if "+" in text and " " not in text and not invalid:
        _add(found, "url_form", confidence - 0.1, reasons + ["plus signs may stand for spaces"])


def _detect_html(text: str, found: list) -> None:
    if "&" not in text:
        return
    names = _ENTITY_DETECT_RE.findall(text)
    known = sum(1 for name in names if name[0] == "#" or name + ";" in html.entities.html5)
    if known:
        _add(found, "html_named", 0.9 if known >= 2 else 0.85, [f"{known} HTML character reference(s)"])


def _detect_js(text: str, found: list) -> None:
    if "\\" not in text:
        return
    count = len(_JS_DETECT_RE.findall(text))
    if count:
        if _HEX_ESC_DETECT_RE.fullmatch(text):
            # Whole value is \xNN pairs: more likely raw bytes than a JavaScript string.
            _add(found, "js_unicode", 0.6, [f"{count} \\x escape(s); could also be a JavaScript string"])
        else:
            _add(found, "js_unicode", 0.85, [f"{count} JavaScript \\u or \\x escape sequence(s)"])
    elif len(_JS_OCTAL_DETECT_RE.findall(text)) >= 2:
        _add(found, "js_unicode", 0.6, ["several three-digit octal escapes"])


def _hex_plain_confidence(text: str, raw: bytes) -> tuple:
    digits_only = text.isdigit()
    kind, name = _payload_kind(raw)
    if kind == "magic":
        return 0.9, f"decoded bytes start like {name} data"
    if kind == "text":
        # A few random bytes are printable by chance; trust grows with length.
        if digits_only:
            return (0.7 if len(text) >= 12 else 0.4), "decodes to readable text, but is also a plain number"
        if len(text) >= 12:
            return 0.85, "decodes to readable text"
        return (0.5 if len(text) >= 8 else 0.4), "decodes to readable text, but is short enough to be chance"
    if len(text) in _DIGEST_HEX_LENGTHS:
        return 0.35, "length matches a digest size, so it is more likely a hash than encoded data"
    if digits_only:
        return 0.1, "only digits"
    if not any(char.isdigit() for char in text):
        return 0.25, "only the letters a-f, which ordinary words can also consist of"
    return (0.5 if len(text) >= 8 else 0.3), "decodes to bytes that are not readable text"


def _detect_hex(text: str, found: list) -> None:
    if _HEX_PLAIN_DETECT_RE.fullmatch(text):
        if len(text) % 2:
            return
        confidence, why = _hex_plain_confidence(text, bytes.fromhex(text))
        _add(found, "hex", confidence, ["only hexadecimal digits, even length", why])
        return
    shapes = (
        ("hex_0x", _HEX_0X_DETECT_RE, "0x prefix followed by hex digits", (0.9, 0.9, 0.6)),
        ("hex_escaped", _HEX_ESC_DETECT_RE, "sequence of \\xNN escapes", (0.9, 0.9, 0.55)),
        ("hex_c_array", _HEX_C_DETECT_RE, "comma-separated 0xNN values", (0.9, 0.9, 0.55)),
        ("hex_spaced", _HEX_SPACED_DETECT_RE, "space-separated hex byte pairs", (0.85, 0.9, 0.45)),
        ("hex_colon", _HEX_COLON_DETECT_RE, "colon-separated hex byte pairs", (0.85, 0.9, 0.45)),
    )
    for codec_id, pattern, shape, weights in shapes:
        if not pattern.fullmatch(text):
            continue
        raw = _try(_hex_dec, text)
        if raw is None:
            return
        confidence, why, kind = _score(raw, *weights)
        reasons = [shape, why]
        if codec_id == "hex_colon" and len(raw) == 6 and kind == "binary":
            reasons.append("six groups also fit a MAC address")
        _add(found, codec_id, confidence, reasons)
        return


def _detect_numeric(text: str, found: list) -> None:
    if _BIN_DETECT_RE.fullmatch(text):
        raw = _try(_binary_dec, text)
        if raw is not None:
            confidence, why, _kind = _score(raw, 0.9, 0.9, 0.5, min_len=2)
            _add(found, "binary", confidence, ["groups of eight binary digits", why])
        return
    if _OCT_DETECT_RE.fullmatch(text):
        raw = _try(_octal_dec, text)
        if raw is not None and _is_readable(raw):
            _add(found, "octal", 0.55, ["three-digit octal groups that decode to readable text"])
    if _DEC_DETECT_RE.fullmatch(text):
        raw = _try(_decimal_dec, text)
        if raw is not None and _is_readable(raw):
            _add(found, "decimal", 0.5, ["numbers 0-255 that decode to readable text"])


def _char_classes(body: str) -> int:
    return sum(1 for pattern in ("[a-z]", "[A-Z]", "[0-9]", "[+/_-]") if re.search(pattern, body))


def _detect_base64(text: str, found: list) -> None:
    # Line wrapping is fine; spaces would let ordinary sentences through.
    if " " in text or "\t" in text:
        return
    compact = _unspace(text) if ("\n" in text or "\r" in text) else text
    if _B64_STD_DETECT_RE.fullmatch(compact):
        codec_id, alphabet = "base64", "standard Base64 alphabet"
    elif _B64_URL_DETECT_RE.fullmatch(compact):
        codec_id, alphabet = "base64url", "URL-safe Base64 alphabet"
    else:
        return
    body = compact.rstrip("=")
    padding = len(compact) - len(body)
    if len(body) % 4 == 1 or (padding and len(compact) % 4) or (len(body) < 8 and not padding):
        return
    raw = _try(_b64_dec, compact)
    if raw is None:
        return
    classes = _char_classes(body)
    kind, name = _payload_kind(raw)
    reasons = [alphabet + " with a valid length"]
    if padding:
        reasons.append("correct = padding")
    if kind == "text":
        reasons.append("decodes to readable text")
        # Unpadded words decode to printable bytes by chance often enough to matter,
        # so trust needs padding, a mix of character classes, or length.
        if padding or (classes >= 3 and len(body) >= 16):
            confidence = 0.9
        elif len(body) >= 24:
            confidence = 0.85
        else:
            if len(body) < 12:
                confidence = 0.4
            elif classes >= 3:
                confidence = 0.6
            else:
                confidence = 0.55 if len(body) >= 16 else 0.5
            reasons.append("short and unpadded, so it could also be an ordinary word")
    elif kind == "magic":
        confidence = 0.9
        reasons.append(f"decoded bytes start like {name} data")
    elif _HEX_BODY_RE.fullmatch(body):
        return   # a hex string is the simpler explanation
    elif classes >= 3 and len(body) >= 16:
        confidence = 0.55 if padding else 0.45
        reasons.append("decodes to bytes that are not readable text")
    elif padding and classes >= 2:
        confidence = 0.4
        reasons.append("decodes to bytes that are not readable text")
    else:
        return   # word-like: letters only, nothing readable underneath
    _add(found, codec_id, confidence, reasons)


def _detect_base32(text: str, found: list) -> None:
    if not _B32_DETECT_RE.fullmatch(text):
        return
    body = text.rstrip("=")
    padding = len(text) - len(body)
    if len(body) % 8 not in _B32_TAILS or (padding and len(text) % 8):
        return
    raw = _try(_b32_dec, text)
    if raw is None:
        return
    has_digit = any(char.isdigit() for char in body)
    # Upper-case words fit the alphabet, so unpadded values need digits or length to be trusted.
    if padding or (has_digit and len(body) >= 16):
        readable = 0.85
    else:
        readable = 0.6 if len(body) >= 24 else 0.4
    binary = 0.5 if padding else (0.3 if has_digit and len(body) >= 16 else 0.0)
    confidence, why, _kind = _score(raw, readable, 0.85, binary)
    _add(found, "base32", confidence, ["Base32 alphabet (A-Z, 2-7) with a valid length", why])


def _detect_base58(text: str, found: list) -> None:
    if not _B58_DETECT_RE.fullmatch(text) or _HEX_BODY_RE.fullmatch(text) or _char_classes(text) < 2:
        return
    raw = _try(_b58_dec, text)
    if raw is not None and _is_readable(raw, 12):
        _add(found, "base58", 0.6, ["Base58 (Bitcoin) alphabet", "decodes to readable text"])


def _detect_ascii85(text: str, found: list) -> None:
    if text.startswith("<~") and _A85_DETECT_RE.fullmatch(text):
        raw = _try(_a85_dec, text)
        if raw is not None:
            confidence, why, _kind = _score(raw, 0.9, 0.9, 0.6)
            _add(found, "ascii85", confidence, ["framed by <~ and ~>", why])


def _detect_qp(text: str, found: list) -> None:
    total = text.count("=")
    if not total or "&" in text:
        return
    values = _QP_RE.findall(text)
    soft = len(_QP_SOFT_RE.findall(text))
    if total - len(values) - soft:
        return
    # Printable ASCII is never escaped by a QP encoder, so only these count as evidence.
    strong = sum(1 for value in values if value == "3D" or int(value, 16) >= 0x80 or value in ("09", "0A", "0D"))
    if strong >= 2 or (strong and soft):
        _add(found, "quoted_printable", 0.7, [f"{strong} Quoted-Printable escape(s) for non-ASCII or = bytes"])
    elif strong or soft:
        _add(found, "quoted_printable", 0.4, ["a single Quoted-Printable escape or soft line break"])


def _detect_idna(text: str, found: list) -> None:
    if "xn--" not in text.lower() or not _HOST_RE.fullmatch(text):
        return
    if not any(label.lower().startswith("xn--") for label in text.split(".")):
        return
    if _try(_idna_dec, text) is not None:
        _add(found, "idna", 0.9, ["host name with an xn-- (Punycode) label"])


def _detect_epoch(text: str, found: list) -> None:
    if _DIGITS_10_RE.fullmatch(text) and _EPOCH_MIN <= int(text[:10]) < _EPOCH_MAX:
        _add(found, "epoch_seconds", 0.7,
             ["ten digits in the epoch-seconds range for 2000-2100", "reads as " + _epoch_seconds_dec(text)])
    elif _DIGITS_13_RE.fullmatch(text) and _EPOCH_MIN * 1000 <= int(text) < _EPOCH_MAX * 1000:
        _add(found, "epoch_millis", 0.75,
             ["thirteen digits in the epoch-milliseconds range for 2000-2100",
              "reads as " + _epoch_millis_dec(text)])


def _detect_hash(text: str, found: list) -> None:
    names = identify_hash(text)
    if not names:
        return
    if not _HEX_DIGEST_RE.fullmatch(text):
        confidence = 0.9   # structured format with its own prefix
    elif len(text) >= 32:
        confidence = 0.6
    elif text.isdigit() or not any(char.isdigit() for char in text):
        return             # a short number or an a-f word is not worth calling a checksum
    else:
        confidence = 0.3
    _add(found, "hash", confidence,
         ["format matches " + ", ".join(names), "one-way value: identification only"], "", "")


_TEXT_DETECTORS = (
    _detect_jwt, _detect_json, _detect_url, _detect_html, _detect_js, _detect_hex,
    _detect_numeric, _detect_base64, _detect_base32, _detect_base58, _detect_ascii85,
    _detect_qp, _detect_idna, _detect_epoch, _detect_hash,
)


def _detect_bytes(raw: bytes, is_text: bool, found: list) -> None:
    if raw.startswith(_GZIP_MAGIC):
        if _stream_ok(raw, _WBITS_GZIP):
            _add(found, "gzip", 0.95, ["gzip magic bytes 1f 8b 08", "stream inflates"])
        else:
            _add(found, "gzip", 0.4, ["gzip magic bytes 1f 8b 08", "stream does not inflate cleanly"])
    elif _zlib_header(raw):
        if _stream_ok(raw, _WBITS_ZLIB):
            _add(found, "zlib", 0.9, ["valid zlib header", "stream inflates"])
    elif not is_text and len(raw) >= 8:
        try:
            unpacked = _inflate(raw, _WBITS_RAW, _TRIAL_INFLATE_BYTES)
        except _TooLarge:
            unpacked = b"x"
        except CodecError:
            unpacked = b""
        if unpacked:
            _add(found, "deflate", 0.65, ["no header, but the bytes inflate as a raw deflate stream"])
    shape = _utf16_shape(raw)
    if shape is not None:
        _add(found, shape[0], shape[1], [shape[2]])


def detect(data: Data) -> list:
    """Rank the encodings ``data`` plausibly carries, most confident first.

    Each ``Guess`` has a confidence between 0 and 1 and the reasons behind it.
    Structural checks are confirmed by a bounded trial decode, and a value
    that merely fits an alphabet (an ordinary word is valid Base64) is not
    reported unless something readable or recognisable is underneath. Returns
    an empty list for empty input, unsupported types and data over
    ``MAX_INPUT``. Ordering is deterministic.
    """
    if not isinstance(data, (bytes, bytearray, str)) or not data or len(data) > MAX_INPUT:
        return []
    raw = to_bytes(data)
    try:
        text: Optional[str] = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    found: list = []
    _detect_bytes(raw, text is not None, found)
    stripped = text.strip() if text is not None else ""
    if stripped:
        for detector in _TEXT_DETECTORS:
            detector(stripped, found)
    best: dict = {}
    for guess in found:
        if guess.kind not in best or guess.confidence > best[guess.kind].confidence:
            best[guess.kind] = guess
    return sorted(best.values(), key=lambda guess: (-guess.confidence, guess.kind))


# --------------------------------------------------------------------------
# Smart decode
# --------------------------------------------------------------------------

# Decodes that reveal an inner value. Conversions such as epoch timestamps and
# one-way shapes such as hashes are reported by detect() but never auto-applied.
_SMART_CODECS = frozenset({
    "url_component", "html_named", "base64", "base64url", "base32", "base58", "ascii85",
    "hex", "hex_0x", "hex_escaped", "hex_c_array", "hex_spaced", "hex_colon", "binary",
    "js_unicode", "json_string", "quoted_printable", "idna", "jwt",
    "gzip", "zlib", "deflate", "utf16le", "utf16be",
})


def _fingerprint(value: Data) -> bytes:
    return hashlib.sha256(to_bytes(value)).digest()


def smart_decode(data: Data, *, max_layers: int = 8) -> ChainResult:
    """Peel encoding layers until the value is plain text, JSON or undecodable.

    Each round asks ``detect`` for the most confident reversible decode
    (``SMART_MIN_CONFIDENCE`` or better) and applies it. Processing stops when
    the value parses as a JSON object or array, when no confident decode is
    left, when a decode would not change the value or would return to an
    earlier one, when the suggested decode fails (for example a stream that
    inflates past the output cap), after ``max_layers`` layers (clamped to
    ``MAX_LAYERS``), or when a layer grows beyond ``MAX_INPUT``.
    ``ChainResult.stopped`` names the reason and every applied layer is
    recorded with its intermediate output.
    """
    data = _check_data(data)
    if isinstance(max_layers, bool) or not isinstance(max_layers, int):
        raise CodecError("max_layers must be an integer")
    layers = max(0, min(max_layers, MAX_LAYERS))
    if len(data) > MAX_INPUT:
        message = f"input exceeds the {MAX_INPUT} character/byte cap"
        return ChainResult(data, data, (), False, message, "size-cap")
    current = data
    seen = {_fingerprint(current)}
    done: list = []
    while True:
        if _is_json_document(current):
            stopped = "json"
            break
        candidates = [
            guess for guess in detect(current)
            if guess.direction == "decode" and guess.codec_id in _SMART_CODECS
            and guess.confidence >= SMART_MIN_CONFIDENCE
        ]
        if not candidates:
            stopped = "plain-text" if isinstance(current, str) else "binary"
            break
        if len(done) >= layers:
            stopped = "layer-cap"
            break
        looped = False
        failed = False
        advanced = False
        for guess in candidates:
            try:
                output = apply(guess.codec_id, current, direction="decode")
            except CodecError:
                failed = True   # e.g. a stream that inflates past the output cap
                continue
            if not output or to_bytes(output) == to_bytes(current):
                continue
            mark = _fingerprint(output)
            if mark in seen:
                looped = True
                continue
            seen.add(mark)
            done.append(ChainStep(len(done), guess.codec_id, "decode", {}, True, output, "",
                                  len(current), guess.reasons))
            current = output
            advanced = True
            break
        if not advanced:
            stopped = "loop" if looped else ("decode-failed" if failed else "unchanged")
            break
        if len(current) > MAX_INPUT:
            stopped = "size-cap"
            break
    return ChainResult(data, current, tuple(done), True, "", stopped)
