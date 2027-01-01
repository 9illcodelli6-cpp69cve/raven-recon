"""What makes a value harmless, and for which class: escaping functions, casts, patterns and functions that only look safe."""
from __future__ import annotations

import re

from .catalog import ALL

# A text that can only hold characters outside these sets cannot break out in that class.
_BREAKS = {
    "sql": "'\"\\;()` \t\n=*/,", "cmd": ";|&$`\n<>()\"'\\ \t{}*?~#", "code": "([`;=+", "template": "{<$#%", "path": "/\\", "include": "/\\", "ssrf": "./:@",
    "redirect": "./:\\@", "xss": "<>\"'", "upload": ".", "deser": "+/=:{", "xml": "<", "nosql": "", "archive": "+/=",
}
_CLASS = {"d": set("0123456789"), "s": set(" \t\n"), "w": set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")}
_ANY = {chr(c) for c in range(32, 127)} | {"\t", "\n"}


def _escape(c: str) -> set:
    if c in _CLASS:
        return _CLASS[c]
    if c.lower() in _CLASS and c.isupper():
        return _ANY - _CLASS[c.lower()]
    return set() if c in "bBAzZ" else {{"n": "\n", "t": "\t", "r": "\r"}.get(c, c)}


def _set(rx: str, i: int) -> tuple:
    """Characters of a ``[...]`` whose ``[`` is at ``i``, and the index after it."""
    j, out, negate = i + 1, set(), rx[i + 1:i + 2] == "^"
    j += negate
    first = True
    while j < len(rx) and (rx[j] != "]" or first):
        first = False
        if rx.startswith("[:", j) and ":]" in rx[j:]:
            name = rx[j + 2:rx.index(":]", j)]
            out |= {"alnum": _CLASS["w"] - {"_"}, "alpha": _CLASS["w"] - _CLASS["d"] - {"_"}, "digit": _CLASS["d"], "space": _CLASS["s"]}.get(name, _ANY)
            j = rx.index(":]", j) + 2
            continue
        if rx[j] == "\\" and j + 1 < len(rx):
            one, j = _escape(rx[j + 1]), j + 2
        else:
            one, j = {rx[j]}, j + 1
        if rx[j:j + 1] == "-" and rx[j + 1:j + 2] not in ("]", "") and len(one) == 1:
            end = rx[j + 2:j + 3] if rx[j + 1] == "\\" else rx[j + 1]
            j += 3 if rx[j + 1] == "\\" else 2
            one = {chr(c) for c in range(ord(min(one)), min(ord(end or " "), 126) + 1)}
        out |= one
    return (_ANY - out if negate else out), j + 1


def characters(rx: str, whole: bool = False):
    """Every printable ASCII character a match of ``rx`` can hold, or None when the pattern does not cover the whole text."""
    rx = re.sub(r"^\(\?[a-zA-Z]+\)", "", rx)
    start, end = rx.startswith(("^", "\\A")), re.search(r"(?<!\\)\$$|\\[zZ]$", rx) is not None
    if not (start and end or whole) or len(rx) > 2000:
        return None
    out, i, depth = set(), 0, 0
    while i < len(rx):
        c = rx[i]
        if c == "\\" and i + 1 < len(rx):
            out |= _escape(rx[i + 1])
            i += 2
        elif c == "[":
            got, i = _set(rx, i)
            out |= got
        elif c == "(":
            depth += 1
            m = re.match(r"\((?:\?(?:[:=!>]|<[=!]|P?<\w+>|[a-z]+:|P=\w+|P>\w+))?", rx[i:])
            i += len(m[0])
        elif c == ")":
            depth, i = depth - 1, i + 1
        elif c == "{" and (m := re.match(r"\{\d*,?\d*\}", rx[i:])):
            i += len(m[0])
        elif c == ".":
            return None
        elif c == "|" and depth <= 0 and not whole:
            return None                                # ^a|b$ holds one side only
        else:
            if c not in "^$|*+?":
                out.add(c)
            i += 1
    return out


def by_characters(allowed: set) -> frozenset:
    """Classes that text made of ``allowed`` cannot break."""
    return frozenset(c for c, bad in _BREAKS.items() if not allowed & set(bad))


def strip_delimiters(rx: str) -> str:
    """The pattern inside a PHP ``/.../i``."""
    if len(rx) > 2 and not rx[0].isalnum() and rx[0] not in "\\ ":
        end = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(rx[0], rx[0])
        at = rx.rfind(end)
        if at > 0:
            return rx[1:at]
    return rx


def matching(rx: str, lang: str, whole: bool = False, start: bool = False) -> frozenset:
    """Classes that are harmless once a text matched ``rx``. ``start``: the call itself matches at the start only."""
    rx = strip_delimiters(rx) if lang == "php" else rx
    got = characters("^" + rx if start and not rx.startswith("^") else rx, whole)
    kinds = by_characters(got) if got is not None else frozenset()
    m = re.match(r"\^\\?/(\[(?:[^\]\\]|\\.)+\]|\\[wd])", rx)      # one slash, then something that is no slash: a local address
    if m and not (_set(m[1], 0)[0] if m[1][0] == "[" else _escape(m[1][1])) & {"/", "\\"}:
        kinds |= {"redirect"}
    return kinds


def removing(rx: str, lang: str) -> frozenset:
    """Classes that are harmless once every match of ``rx`` was removed: ``[^a-z0-9]`` leaves letters and digits."""
    rx = strip_delimiters(rx) if lang == "php" else rx
    m = re.fullmatch(r"(\[\^(?:[^\]\\]|\\.)+\]|\\[WD])[+*]?", rx)
    if m:
        left = _ANY - (_set(rx, 0)[0] if rx[0] == "[" else _escape(rx[1]))
        return by_characters(left)
    m = re.fullmatch(r"(\[(?!\^)(?:[^\]\\]|\\.)+\])[+*]?", rx)
    return by_characters(_ANY - _set(rx, 0)[0]) if m else frozenset()


def taken(rx: str, lang: str) -> frozenset:
    """Classes that are harmless for what ``rx`` takes out of a text: its groups, or the match when it has none."""
    rx = strip_delimiters(rx) if lang == "php" else rx
    groups = re.findall(r"(?<!\\)\((?!\?(?!P?<\w))((?:[^()\\]|\\.)*)\)", rx)
    got = [characters(re.sub(r"^\?P?<\w+>", "", g), True) for g in groups] if groups else [characters(rx.removeprefix("^").removesuffix("$"), True)]
    return by_characters(set().union(*got)) if None not in got else frozenset()


def _table(text: str) -> dict:
    out = {}
    for line in text.strip().splitlines():
        what, _, names = line.partition("|")
        kinds = ALL if what.strip() == "all" else frozenset(what.split())
        for n in names.split():
            out[n] = kinds
    return out


# Full names, ".method" names and plain function names. "esc" marks SQL escaping that only helps inside quotes.
CLEANERS = {
    "py": _table("""
all | int float bool len abs round hash ord uuid.UUID decimal.Decimal Decimal ipaddress.ip_address ipaddress.ip_network datetime.datetime.strptime datetime.datetime.fromisoformat datetime.date.fromisoformat hashlib.md5 hashlib.sha1 hashlib.sha256 hashlib.sha512 hashlib.new base64.b64encode base64.urlsafe_b64encode binascii.hexlify uuid.uuid4 uuid.uuid5 django.utils.text.slugify slugify isinstance type id bson.ObjectId bson.objectid.ObjectId django.utils.dateparse.parse_date
xss | html.escape markupsafe.escape flask.escape cgi.escape django.utils.html.escape django.utils.html.conditional_escape bleach.clean nh3.clean django.utils.html.strip_tags lxml.html.clean.clean_html xml.sax.saxutils.escape odoo.tools.html_escape odoo.tools.html_sanitize flask.jsonify flask.json.jsonify
cmd | shlex.quote pipes.quote shlex.join
path include | os.path.basename werkzeug.utils.safe_join flask.safe_join django.utils._os.safe_join ntpath.basename posixpath.basename
path include cmd upload_name | werkzeug.utils.secure_filename werkzeug.secure_filename django.utils.text.get_valid_filename
sql | psycopg2.sql.Identifier psycopg2.sql.Literal psycopg.sql.Identifier psycopg.sql.Literal psycopg2.extensions.quote_ident .quote_name .quote_ident .quote_identifier
code template xss | re.escape
xss cmd sql path include | urllib.parse.quote_plus urllib.parse.urlencode
xss cmd sql template code | urllib.parse.quote
ssrf redirect | urllib.parse.quote_plus urllib.parse.urlencode
redirect | django.utils.http.iri_to_uri_safe
"""),
    "php": _table("""
all | intval floatval doubleval boolval absint count sizeof strlen mb_strlen abs ceil floor round md5 sha1 crc32 hash hash_hmac bin2hex base64_encode number_format is_numeric is_int is_array is_string sanitize_key sanitize_title sanitize_html_class sanitize_user password_hash wp_hash_password wp_hash wp_create_nonce strtotime date gmdate date_i18n uniqid wp_generate_password random_int Str.slug Str.uuid bcrypt ctype_digit ctype_alnum wp_parse_id_list wp_validate_boolean rest_sanitize_boolean hexdec ord ip2long inet_pton Carbon.parse DateTime DateTimeImmutable
xss | htmlspecialchars htmlentities esc_html esc_attr esc_textarea esc_js esc_url esc_xml wp_kses wp_kses_post wp_kses_data strip_tags wp_strip_all_tags sanitize_text_field sanitize_textarea_field sanitize_email e json_encode wp_json_encode tag_escape wp_filter_nohtml_kses esc_html__ esc_attr__ nl2br_esc Html.encode Html.purify .purify filter_xss check_plain Html.escape Xss.filter
xss template | twig_escape_filter
cmd | escapeshellarg escapeshellcmd
path include | basename sanitize_file_name wp_basename wp_unique_filename_ validate_file_
sql | .quote .quoteName .quoteIdentifier sanitize_sql_orderby mysqli_stmt_bind_param
xss cmd sql path include ssrf redirect template code | urlencode rawurlencode http_build_query
redirect | wp_validate_redirect
"""),
    "js": _table("""
all | parseInt parseFloat Number Boolean BigInt isNaN isFinite Date mongoose.Types.ObjectId mongoose.Types.ObjectId.createFromHexString ObjectId mongodb.ObjectId .toFixed .getTime crypto.createHash crypto.createHmac .digest bcrypt.hash bcrypt.hashSync btoa uuid.v4 uuid.v5 slugify Math.floor Math.round Math.min Math.max Math.abs Math.trunc .localeCompare Number.parseInt Number.parseFloat Number.isInteger
xss | DOMPurify.sanitize dompurify.sanitize isomorphic-dompurify.sanitize escape-html he.encode he.escape lodash.escape lodash.escape validator.escape sanitize-html xss escapeHtml escapeHTML htmlEscape sanitizeHtml xss-filters.inHTMLData JSON.stringify_html entities.encode html-entities.encode
xss sql cmd path include ssrf redirect template code | encodeURIComponent querystring.escape
xss | encodeURI escape
path include | path.basename sanitize-filename sanitizeFilename path.win32.basename path.posix.basename
sql | mysql.escape mysql2.escape mysql.escapeId mysql2.escapeId sqlstring.escape sqlstring.escapeId .escape .escapeId .escapeLiteral .escapeIdentifier pg-format pg-format.literal pg-format.ident mysql.format mysql2.format sqlstring.format pg.escapeLiteral pg.escapeIdentifier
nosql | String mongo-sanitize express-mongo-sanitize.sanitize .toString
cmd | shell-quote.quote shell-escape shescape.quote .quote
code template | lodash.escapeRegExp escape-string-regexp
"""),
}
CLEANERS["php"] = {n if "." in n else n.lower(): kinds for n, kinds in CLEANERS["php"].items()}
CLEANERS["py"].update({k: v | {"xss", "cmd", "sql", "path", "include"} for k, v in CLEANERS["py"].items() if k in ("urllib.parse.quote_plus", "urllib.parse.urlencode")})
# These escape for a quoted SQL string; without quotes around the value they do nothing.
QUOTE_ONLY = {"php": frozenset(("mysqli_real_escape_string", "mysql_real_escape_string", "mysql_escape_string", "pg_escape_string", "addslashes", "esc_sql", ".real_escape_string", ".escape_string",
                                "wp_slash", ".esc_sql", "._escape", "sqlite_escape_string", ".escapeString", "SQLite3.escapeString")),
              "py": frozenset((".escape_string", "pymysql.converters.escape_string", "MySQLdb.escape_string")), "js": frozenset()}
UNSLASH = frozenset(("wp_unslash", "stripslashes", "stripslashes_deep", "stripcslashes", "html_entity_decode", "urldecode", "rawurldecode", "base64_decode"))
# Results that say something about a value but do not carry it.
FACTS = re.compile(r"^(?:is|has|can|should|was|does|check|verify|validate|valid|matches|exists?|includes|contains|startswith|endswith|startsWith|endsWith|starts_with|ends_with|str_contains|str_starts_with|"
                   r"str_ends_with|indexOf|lastIndexOf|search|test|every|some|equals?|compare\w*|isdigit|isalnum|isalpha|isnumeric|isdecimal|isidentifier|isupper|islower|"
                   r"strpos|stripos|strrpos|strcmp|strcasecmp|strncmp|in_array|array_key_exists|length|size|file_exists|filesize|filemtime|exec_ok|count)$"
                   r"|^(?:is|has|can)(?:_|[A-Z])")
# Looked up by the value: what comes back is not the value.
LOOKUPS = re.compile(r"^(?:find|fetch|load|query|select|lookup|search|count|create|insert|save|store|update|delete|remove|destroy|register|send|post|put|dispatch|emit|publish|log|debug|info|warn|error|"
                     r"exists|authenticate|login|hash|encrypt|sign|open|read|write|list|add|set|notify|track|render|execute|exec|run|filter|aggregate|first|one|all|group|annotate|order|values|"
                     r"get_object_or_404|get_list_or_404|findOrFail|first_or_404|get_or_404|get_post|get_user|get_option|get_term|get|has|wp_insert|wp_update|mail|wp_mail|collect|make|abort|redirect|url_for|reverse|"
                     r"route|url|asset|view|trigger|assign|subscribe|unsubscribe|connect|close|print|import|request|head|patch|options|download|upload|stat|lstat|access|mkdir|unlink)"
                     r"(?:$|_|[A-Z]|\d|By|One|All|Many)")
COPIES = frozenset("""str unicode bytes bytearray list tuple set frozenset dict sorted reversed iter next enumerate zip map filter repr format print_r var_export copy.copy copy.deepcopy json.loads json.dumps json.load
    simplejson.loads ujson.loads orjson.loads urllib.parse.unquote urllib.parse.unquote_plus urllib.parse.urlparse urllib.parse.urlsplit urllib.parse.parse_qs urllib.parse.parse_qsl urllib.parse.urljoin urllib.parse.urlunparse urllib.parse.urlunsplit
    base64.b64decode base64.urlsafe_b64decode base64.decodebytes binascii.unhexlify codecs.decode io.BytesIO io.StringIO zlib.decompress gzip.decompress os.path.join os.path.normpath os.path.abspath os.path.realpath
    os.path.expanduser os.path.expandvars os.path.splitext os.path.split os.path.dirname pathlib.Path pathlib.PurePath pathlib.PosixPath pathlib.PurePosixPath tempfile.mktemp tarfile.open zipfile.ZipFile html.unescape re.split re.findall textwrap.dedent string.Template
    tarfile.TarFile urllib.request.Request django.utils.encoding.force_str django.utils.encoding.smart_str werkzeug.urls.url_unquote markdown.markdown min max itertools.chain collections.OrderedDict
    trim ltrim rtrim chop strtolower strtoupper ucfirst ucwords lcfirst mb_strtolower mb_strtoupper mb_substr substr str_replace str_ireplace substr_replace preg_replace preg_split preg_quote explode implode join sprintf vsprintf str_pad
    str_repeat strrev nl2br wordwrap chunk_split strtr number_ urldecode rawurldecode base64_decode html_entity_decode htmlspecialchars_decode json_decode utf8_encode utf8_decode mb_convert_encoding iconv stripslashes
    stripslashes_deep stripcslashes wp_unslash maybe_unserialize array_merge array_merge_recursive array_replace array_values array_keys array_unique array_filter array_map array_slice array_shift array_pop array_reverse array_combine array_flip array_column
    array_pad array_fill_keys array_intersect_key array_diff array_diff_key array_walk compact current reset end key parse_str parse_url parse_ini_string realpath dirname pathinfo path_join esc_url_raw sanitize_url trailingslashit untrailingslashit wp_normalize_path
    wp_parse_args shortcode_atts add_query_arg remove_query_arg strval settype gzuncompress gzinflate hex2bin pack unpack apply_filters do_shortcode wpautop wptexturize convert_chars strstr stristr strrchr ltrim filter_var mb_strcut
    String Array.from Object.assign Object.values Object.entries Object.keys Object.fromEntries JSON.parse JSON.stringify decodeURIComponent decodeURI unescape atob Buffer.from Buffer.concat path.join path.resolve path.normalize path.dirname
    path.extname path.relative path.parse path.posix.join url.parse url.resolve url.format URL URLSearchParams qs.parse qs.stringify querystring.parse querystring.stringify util.format structuredClone zlib.inflateSync zlib.gunzipSync zlib.unzipSync zlib.brotliDecompressSync lodash.get lodash.pick lodash.omit lodash.merge
    lodash.cloneDeep lodash.defaults lodash.trim lodash.toString lodash.toLower lodash.camelCase lodash.join lodash.assign lodash.extend lodash.map Promise.resolve Promise.all marked marked.parse marked.marked Buffer url.fileURLToPath String.raw Set Map Array
    compile template_from_string handlebars.SafeString""".split())
# Taken from a URL or a name: a check of the part says something about the whole.
PART = {"host": frozenset(("ssrf", "redirect")), "ext": frozenset(("upload",)), "base": frozenset(("path", "include")), "scheme": frozenset()}
GROW = frozenset("append add push unshift insert extend update setdefault write writelines appendleft concat_into array_push array_unshift put merge".split())
STOPS = {"py": frozenset(("abort", "flask.abort", "sys.exit", "exit", "quit", "os._exit", "werkzeug.exceptions.abort", "self.fail", "pytest.fail")),
         "php": frozenset(("wp_die", "wp_send_json", "wp_send_json_error", "wp_send_json_success", "abort", "wp_nonce_ays", "dd", "show_404", "show_error")), "js": frozenset(("process.exit", "notFound", "next/navigation.notFound"))}
