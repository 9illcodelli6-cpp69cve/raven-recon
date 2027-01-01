"""What counts as input, as a dangerous place and as a cleaner, per language and framework. Data, plus the small
conditions that decide whether a call is dangerous at all (``shell=True``, a parser that resolves entities, query text
against bound values)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import ir

# class: (title, CWE, severity of a well supported path, what would disprove it, fix)
CLASSES = {
    "sql": ("Input reaches SQL text", "CWE-89", "medium", "the value is bound as a parameter, limited to fixed column names or cast to a number before this point", "Bind values as parameters; map column names and directions to constants."),
    "nosql": ("Request object reaches a document query", "CWE-943", "low", "the schema or a validator turns the value into a string, or operators such as $ne are rejected (sanitizeFilter, a typeof check)", "Accept only scalar values in filters: check the type or convert with String()."),
    "cmd": ("Input reaches a command line", "CWE-78", "medium", "no shell is involved and the program name is fixed, or the value is limited to safe characters", "Call the program with an argument list and no shell; end options with --."),
    "code": ("Input is run as code", "CWE-95", "medium", "the value is limited to a fixed list, or the evaluator cannot reach names outside a sandbox", "Do not evaluate input: map it to functions that exist."),
    "template": ("Input is compiled as a template", "CWE-1336", "medium", "the template text is fixed and the value is only passed as a variable, or the engine has no expressions", "Keep the template constant and pass input as variables."),
    "deser": ("Input is deserialised into objects", "CWE-502", "medium", "the bytes are signed and the signature is checked first, or only plain data types can be created", "Use JSON, or verify a signature before decoding."),
    "include": ("Input selects a PHP file to run", "CWE-98", "medium", "the name is checked against a fixed list or cannot hold a slash or a dot", "Map the value to constant file names."),
    "path": ("Input reaches a file path", "CWE-22", "medium", "the final path is resolved and compared with the base folder, or the value cannot hold a separator", "Resolve the path and check that it stays in the base folder, or look the file up by id."),
    "upload": ("Uploaded file keeps the name the client sent", "CWE-434", "medium", "the extension is checked against a fixed list, or the folder is not served and never run", "Choose the stored name and extension on the server."),
    "archive": ("Uploaded archive is unpacked without checking its names", "CWE-22", "low", "the runtime refuses members outside the folder (tarfile filter='data', Python 3.14 and later)", "Check every member name, or pass filter='data'."),
    "ssrf": ("Input selects the address of a server-side request", "CWE-918", "medium", "scheme and host are fixed or checked against a list after parsing, and redirects are not followed to other hosts", "Compare the parsed host with a fixed list and block private addresses after resolution."),
    "redirect": ("Input selects the redirect target", "CWE-601", "low", "only relative paths or listed hosts pass, also for //host and /\\host", "Accept paths that start with one slash, or compare the parsed host with your own."),
    "xss": ("Input reaches HTML without escaping", "CWE-79", "medium", "the response is not HTML, a template escapes the value, or it is limited to safe characters", "Escape for the place the value stands in, or build the page with an escaping template."),
    "xml": ("Input is parsed as XML with entities enabled", "CWE-611", "low", "the installed library version does not load external entities, or the document type is rejected first", "Turn off entity resolution and document types in the parser."),
}
ALL = frozenset(CLASSES)

SQL_TEXT = re.compile(r"\b(?:select\b[\s\S]{0,400}?\bfrom|insert\s+into|replace\s+into|update\s+\S+\s+set|delete\s+from|where|order\s+by|group\s+by|having|limit|union|drop\s+(?:table|database)|create\s+\w+|alter\s+table|truncate|call|exec|values|set)\b", re.I)
_DB = re.compile(r"(?:^|[^a-z])(?:db|dbh|database|conn|connection|cursor|cur|cr|pool|client|pg|mysql|mysqli|sql|sqlite|postgres|knex|sequelize|session|engine|tx|trx|transaction|pdo|"
                 r"repo|repository|manager|entitymanager|em|datasource|queryrunner|prisma|wpdb|link|stmt|statement|orm|drizzle)s?(?![a-z])", re.I)
_RES = re.compile(r"(?:^|\.)(?:res|resp|response|reply)(?:\.|$|\()", re.I)
_SHELLS = re.compile(r"(?:^|/)(?:ba|z|k|da|c)?sh$|^cmd(?:\.exe)?$|powershell|pwsh", re.I)


@dataclass(frozen=True)
class Sink:
    cls: str
    args: tuple = (0,)              # positions, names, "recv" or "*"
    when: object = None             # fn(ctx) -> bool
    deep: bool = False              # taint inside a list or object counts too
    name: str = ""


class Ctx:
    """One call while it is judged."""

    __slots__ = ("lang", "ref", "method", "recv", "recv_text", "args", "kw", "node", "state")

    def __init__(self, lang, ref, method, recv, recv_text, args, kw, node, state):
        self.lang, self.ref, self.method, self.recv, self.recv_text = lang, ref, method, recv, recv_text
        self.args, self.kw, self.node, self.state = args, kw, node, state

    def arg(self, key):
        """Value of an argument by position or name, or None."""
        return self.kw.get(key) if isinstance(key, str) else self.args[key] if key < len(self.args) else None

    def text(self, key) -> str:
        v = self.arg(key)
        return v.text or "" if v is not None else ""

    def lit(self, key):
        v = self.arg(key)
        return v.lit if v is not None else None

    def src(self, key):
        """The argument as written."""
        return self.node.kw.get(key) if isinstance(key, str) else self.node.args[key] if key < len(self.node.args) else None

    def option(self, key, name):
        """Literal of a named option in an object argument."""
        v = self.arg(key)
        f = v.fields.get(name) if v is not None and v.fields else None
        return f.lit if f is not None else None


def maybe_sql(c, s) -> bool:
    """``x.query(text)`` where neither x nor the text is known yet: the callers decide."""
    v = c.arg(0)
    return s.cls == "sql" and s.when in (_sqlish, _sql_text) and c.method not in ("get", "each", "any", "many", "one", "none") and v is not None and v.text in (None, "\0") and isinstance(c.recv.typ, (str, type(None))) and c.recv_text not in ("re", "regex")


# ── conditions ───────────────────────────────────────────────────────────────

def _sqlish(c) -> bool:
    return any(SQL_TEXT.search(c.text(i)) for i in (0, 1)) or bool(_DB.search(c.recv_text)) or isinstance(c.recv.typ, str) and bool(_DB.search(c.recv.typ))


def _sql_text(c) -> bool:
    """The method name alone says nothing (``db.get``): the text has to look like SQL."""
    return any(SQL_TEXT.search(c.text(i)) for i in (0, 1))


def _builder(c) -> bool:
    return isinstance(c.recv.typ, str) and "querybuilder" in c.recv.typ.lower() or bool(re.search(r"querybuilder|(?:^|\W)qb\b", c.recv_text, re.I))


def _builder_text(c) -> bool:
    v = c.arg(0)
    return _builder(c) and v is not None and bool(v.text) and v.text != "\0"


def _shell(c) -> bool:
    """subprocess: a shell, or a program name that is input."""
    shell = c.kw.get("shell")
    if shell is not None and shell.lit is not False:
        return True
    first = c.src(0) or c.src("args")
    if isinstance(first, ir.Seq) and first.items:
        v = c.arg(0) or c.arg("args")
        return _list_runs(v, len(first.items))
    return False


def _list_runs(v, n) -> bool:
    """A list command is dangerous when its first item is input, or when it is a shell with -c."""
    rows = [v.fields.get(str(i)) for i in range(n)] if v is not None and v.fields else []
    if not rows or rows[0] is None:
        return False
    return bool(rows[0].taints) or bool(_SHELLS.search(rows[0].text or "")) and any(r is not None and (r.text or "").lower() in ("-c", "/c", "-command") for r in rows[1:3])


def _node_shell(c) -> bool:
    return any(c.option(i, "shell") not in (None, False) for i in (1, 2)) or bool(_SHELLS.search(c.text(0))) and bool(c.args[1:2]) and _list_runs_js(c.args[1])


def _list_runs_js(v) -> bool:
    return any((f.text or "").lower() in ("-c", "/c", "-command") for f in (v.fields or {}).values())


def _yaml(c) -> bool:
    loader = c.src(1) or c.src("Loader")
    return loader is None or not re.search(r"Safe|Base", _last(loader))


def _last(x) -> str:
    return x.name if isinstance(x, ir.Attr) else x.id if isinstance(x, ir.Name) else ""


def _html_type(c) -> bool:
    """The response keeps the default type, which is HTML."""
    for key in ("content_type", "mimetype", "media_type"):
        if key in c.kw and "html" not in c.text(key).lower():
            return False
    for key in ("headers", 2):
        v = c.arg(key)
        if v is not None and v.fields and any("json" in (f.text or "") or "text/plain" in (f.text or "") or "csv" in (f.text or "") for f in v.fields.values()):
            return False
    return _page(c)


def _page(c) -> bool:
    """No earlier call set another content type."""
    return c.state.env.get("#type") is None


def _sends_html(c) -> bool:
    v = c.arg(0)
    if not _RES.search(c.recv_text) or not _page(c) or v is None:
        return False
    return "<" in (v.text or "") or c.method == "send" and not re.search(r"(?:^|\.)reply\b", c.recv_text) and (isinstance(c.src(0), (ir.Cat, ir.Attr, ir.Index)) or bool(v.text) and v.text != "\0" or any(t.pure for t in v.taints))


def _lxml(c) -> bool:
    for key in (1, "parser"):
        v = c.arg(key)
        if v is not None:
            return v.typ != "safe xml parser"
    return True


def _noent(c) -> bool:
    flags = " ".join(_words(a) for a in c.node.args[1:])
    return "LIBXML_NOENT" in flags or "LIBXML_DTDLOAD" in flags


def _words(x) -> str:
    if isinstance(x, ir.Name):
        return x.id
    return " ".join(_words(y) for y in getattr(x, "args", ())) if isinstance(x, ir.Op) else ""


def _location(c) -> bool:
    return c.text(0).lstrip().lower().startswith("location:")


def _is_location(c) -> bool:
    return c.text(0).lower() == "location"


def _no_root(c) -> bool:
    return not any(v.fields and "root" in v.fields for v in c.args[1:])


def _collection(c) -> bool:
    if isinstance(c.recv.typ, str) and re.search(r"collection$|model$", c.recv.typ, re.I):
        return True
    last = c.recv_text.replace("()", "").rsplit(".", 1)[-1]
    return last[:1].isupper() and not last.isupper() and last not in ("Array", "Object", "Promise") or bool(re.search(r"model$|collection|mongo", c.recv_text, re.I))


def _jquery(c) -> bool:
    return bool(re.match(r"(?:\$|jQuery)", c.recv_text)) and (c.method == "html" or "<" in c.text(0))


def _not_allowed(c) -> bool:
    """unserialize without ``allowed_classes => false``."""
    return c.option(1, "allowed_classes") is not False


def _url_text(c) -> bool:
    return re.match(r"https?:", c.text(0)) is not None


def _not_url(c) -> bool:
    return not _url_text(c)


def _outside(c) -> bool:
    return c.lit("local") is False


def _pattern_e(c) -> bool:
    return re.search(r"[a-z]*e[a-z]*$", c.text(0).rpartition("/")[2]) is not None and c.text(0)[:1] == "/"


def _file_arg(c) -> bool:
    return bool(re.search(r"file|image|img|upload|photo|avatar|attach|document|(?:^|\.)f$", c.recv_text, re.I)) or any("files" in t.origin.label.lower() for t in c.recv.taints if hasattr(t.origin, "label"))


def _is_tar(c) -> bool:
    return c.recv.typ == "tarfile" and "filter" not in c.kw


def _string_code(c) -> bool:
    v = c.arg(0)
    return v is not None and any("cat" in t.marks or t.pure for t in v.taints)


def _env(c) -> bool:
    return bool(re.search(r"env|jinja|template|engine|twig", c.recv_text + str(c.recv.typ or ""), re.I))


def _ssh(c) -> bool:
    return bool(re.search(r"ssh|client|conn|remote", c.recv_text + str(c.recv.typ or ""), re.I))


def _redirects(c) -> bool:
    return bool(re.search(r"(?:^|\.)(?:res|resp|response|reply|ctx|context|h|c)(?:\.|$|\()|Response$|^self$", c.recv_text))


def _http_client(c) -> bool:
    text = c.recv_text + " " + (c.recv.typ if isinstance(c.recv.typ, str) else "")
    return bool(re.search(r"(?:^|\W)Http\.|axios|requests\.Session|httpx|aiohttp|http_?(?:client|service)|guzzle|httpclient|urllib3|PoolManager|superagent|(?:^|\W)got\b|Http$", text, re.I))


def _page_goto(c) -> bool:
    return bool(re.search(r"page|tab|browser", c.recv_text, re.I))


def _view_options(c) -> bool:
    v = c.arg(1)
    return bool(_RES.search(c.recv_text)) and v is not None and any(t.pure and not t.path for t in v.taints)


_SQL_ARGS = (0, "sql", "query", "statement", "operation")
_URL = (0, "url")


def _rows(text: str, **conditions) -> dict:
    """``class | names | args | condition | deep`` lines to ``{name: [Sink]}``."""
    out: dict = {}
    for line in text.strip().splitlines():
        cls, names, args, when, deep = ([p.strip() for p in line.split("|")] + ["", "", ""])[:5]
        spec = _SQL_ARGS if args == "sql" else _URL if args == "url" else tuple(int(a) if a.isdigit() else a for a in args.split()) or (0,)
        for name in names.split():
            out.setdefault(name, []).append(Sink(cls, spec, globals()[when] if when else None, bool(deep), name.lstrip(".")))
    return out


def _is_path(c) -> bool:
    return c.recv.typ == "path"


def _self_redirect(c) -> bool:
    return c.recv_text == "self"


def _mongo_py(c) -> bool:
    return bool(re.search(r"collection|mongo|(?:^|\.)(?:db|database)\.\w+$|coll$", c.recv_text, re.I))


_PY = """
sql | .execute .executemany .executescript .fetch .fetchrow .fetchval .read_sql .exec_driver_sql | sql | _sqlish
sql | pandas.read_sql pandas.read_sql_query sqlalchemy.text sqlalchemy.sql.text sqlalchemy.sql.expression.text psycopg2.sql.SQL psycopg.sql.SQL django.db.models.expressions.RawSQL | sql
sql | .raw | 0 raw_query | _sqlish
sql | .extra | where select order_by tables | | deep
cmd | os.system os.popen subprocess.getoutput subprocess.getstatusoutput commands.getoutput commands.getstatusoutput asyncio.create_subprocess_shell | 0 cmd
cmd | subprocess.run subprocess.call subprocess.Popen subprocess.check_output subprocess.check_call | 0 args | _shell | deep
cmd | asyncio.create_subprocess_exec os.execv os.execl os.execvp os.execlp pty.spawn | 0
cmd | .exec_command | 0 command | _ssh
code | eval exec odoo.tools.safe_eval.safe_eval odoo.tools.safe_eval | 0
code | importlib.import_module __import__ | 0
deser | pickle.loads pickle.load cPickle.loads cPickle.load dill.loads dill.load cloudpickle.loads marshal.loads jsonpickle.decode joblib.load pandas.read_pickle torch.load yaml.unsafe_load | 0
deser | yaml.load yaml.load_all | 0 | _yaml
template | flask.render_template_string jinja2.Template django.template.Template mako.template.Template tornado.template.Template | 0 source
template | .from_string | 0 | _env
path | open io.open codecs.open aiofiles.open os.open os.remove os.unlink os.rmdir os.listdir os.scandir os.rename os.replace os.makedirs os.mkdir shutil.copy shutil.copy2 shutil.copyfile shutil.copytree shutil.move shutil.rmtree | 0 1 file dst src
path | flask.send_file send_file starlette.responses.FileResponse fastapi.responses.FileResponse aiohttp.web.FileResponse | 0 path path_or_file
path | flask.send_from_directory | 0 directory
path | .read_text .read_bytes .write_text .write_bytes .unlink .open | recv | _is_path
path | .save | 0 dst | _file_arg
archive | .extractall | recv | _is_tar
ssrf | requests.get requests.post requests.put requests.patch requests.delete requests.head requests.options httpx.get httpx.post httpx.put httpx.patch httpx.delete httpx.head urllib.request.urlopen urllib.request.urlretrieve urllib2.urlopen http.client.HTTPConnection http.client.HTTPSConnection | url
ssrf | requests.request httpx.request httpx.stream | 1 url
ssrf | .get .post .put .patch .delete .head .urlopen | url | _http_client
ssrf | .request .stream | 1 url | _http_client
redirect | flask.redirect werkzeug.utils.redirect django.shortcuts.redirect django.http.HttpResponseRedirect django.http.HttpResponsePermanentRedirect fastapi.responses.RedirectResponse starlette.responses.RedirectResponse aiohttp.web.HTTPFound aiohttp.web.HTTPSeeOther | 0 location url to
redirect | odoo.http.request.redirect | 0 | _outside
redirect | .redirect | 0 | _self_redirect
xss | markupsafe.Markup flask.Markup jinja2.Markup django.utils.safestring.mark_safe django.utils.safestring.SafeString odoo.tools.Markup | 0
xss | django.utils.html.format_html | 0
xss | django.http.HttpResponse flask.make_response flask.Response odoo.http.request.make_response werkzeug.wrappers.Response | 0 content response | _html_type
xss | fastapi.responses.HTMLResponse starlette.responses.HTMLResponse | 0 content
xml | lxml.etree.fromstring lxml.etree.parse lxml.etree.XML | 0 | _lxml
nosql | .find_one .find .aggregate .count_documents .delete_one .delete_many .update_one | 0 filter | _mongo_py | deep
"""

_PHP = """
sql | mysqli_query mysqli_multi_query mysqli_real_query mysqli_prepare pg_query pg_send_query sqlsrv_query odbc_exec | 0 1
sql | mysql_query sqlite_query | 0
sql | .query .exec .multi_query .real_query .prepare .executeQuery .executeStatement .executeUpdate .fetchAll .fetchAssociative .fetchOne .createNativeQuery .createQuery .rawQuery | 0 | _sqlish
sql | .get_results .get_var .get_row .get_col | 0 | _sqlish
sql | DB.raw DB.select DB.statement DB.unprepared DB.insert DB.update DB.delete DB.selectOne DB.scalar .whereRaw .orWhereRaw .orderByRaw .selectRaw .havingRaw .groupByRaw .fromRaw | 0
sql | .where .andWhere .orWhere .having .orderBy .addOrderBy .select .addSelect | 0 | _builder_text
cmd | exec shell_exec system passthru popen proc_open pcntl_exec | 0
cmd | Process.fromShellCommandline | 0
code | eval assert create_function call_user_func call_user_func_array | 0 | _string_code
code | preg_replace | 1 | _pattern_e
deser | unserialize | 0 | _not_allowed
template | .createTemplate Blade.render Blade.compileString | 0
path | fopen file_get_contents readfile file unlink file_put_contents fpassthru show_source highlight_file parse_ini_file rmdir mkdir opendir scandir | 0 | _not_url
path | copy rename | 0 1
path | .download .file BinaryFileResponse Storage.get Storage.download Storage.put Storage.delete File.get File.delete | 0 | _file_resp
upload | move_uploaded_file | 1
ssrf | curl_init wp_remote_get wp_remote_post wp_remote_request wp_remote_head download_url Http.get Http.post Http.put Http.delete fsockopen get_headers | 0
ssrf | file_get_contents fopen readfile | 0 | _url_text
ssrf | curl_setopt | 2 | _curl_url
ssrf | curl_setopt_array | 1
ssrf | .get .post .put .delete .head | 0 | _http_client
ssrf | .request | 1 | _http_client
redirect | header | 0 | _location
redirect | wp_redirect redirect Redirect.to Redirect.away RedirectResponse .away | 0
redirect | .to | 0 | _redirect_to
redirect | .redirect | 0 | _self_this
xss | print print_r wp_die | 0 | _page | deep
xss | HtmlString Markup Response | 0 | _html_php
xml | simplexml_load_string | 0 | _noent
xml | .loadXML | 0 | _noent
"""


def _file_resp(c) -> bool:
    return not c.method or c.method not in ("download", "file") or bool(re.search(r"response", c.recv_text, re.I))


def _curl_url(c) -> bool:
    return _words(c.src(1)) == "CURLOPT_URL"


def _redirect_to(c) -> bool:
    return "redirect" in c.recv_text.lower()


def _self_this(c) -> bool:
    return c.recv_text == "$this"


def _html_php(c) -> bool:
    v = c.arg(2)
    return not (v is not None and v.fields and any("html" not in (f.text or "html") for f in v.fields.values()))


_JS_TEXT = """
sql | .query .execute .raw .$queryRawUnsafe .$executeRawUnsafe .unsafe | 0 | _sqlish
sql | .literal | 0 | _sqlish
sql | .whereRaw .orWhereRaw .orderByRaw .havingRaw .joinRaw .groupByRaw .fromRaw .selectRaw | 0
sql | .all .get .run .each .prepare .exec .any .one .none .manyOrNone .oneOrNone .many | 0 | _sql_text
sql | .where .andWhere .orWhere .having .andHaving .select .addSelect | 0 | _builder_text
sql | .orderBy .addOrderBy | 0 | _builder
sql | @prisma/client.Prisma.raw drizzle-orm.sql.raw sequelize.literal sequelize.Sequelize.literal sequelize.Op.literal | 0
cmd | child_process.exec child_process.execSync shelljs.exec execa.command execa.commandSync execa.execaCommand | 0
cmd | child_process.spawn child_process.spawnSync child_process.execFile child_process.execFileSync child_process.fork execa execa.execa cross-spawn | 0
cmd | child_process.spawn child_process.spawnSync child_process.execFile child_process.execFileSync cross-spawn execa execa.execa | 1 | _node_shell | deep
code | eval Function | 0 1 2 3
code | vm.runInNewContext vm.runInThisContext vm.runInContext vm.Script vm.compileFunction vm2.VM.run | 0
code | setTimeout setInterval | 0 | _string_code
code | require import | 0
deser | node-serialize.unserialize serialize-to-js.deserialize funcster.deepDeserialize cryo.parse js-yaml.unsafeLoad | 0
template | ejs.render ejs.compile pug.render pug.compile jade.render jade.compile handlebars.compile handlebars.precompile nunjucks.renderString nunjucks.compile lodash.template underscore.template dot.template doT.template eta.renderString swig.render | 0
template | .render | 1 | _view_options
path | fs.readFile fs.readFileSync fs.writeFile fs.writeFileSync fs.appendFile fs.appendFileSync fs.createReadStream fs.createWriteStream fs.unlink fs.unlinkSync fs.rm fs.rmSync fs.rmdir fs.readdir fs.readdirSync fs.open fs.openSync fs.remove fs.readJson fs.outputFile fs.mkdir fs.mkdirSync | 0
path | fs.rename fs.renameSync fs.copyFile fs.copyFileSync fs.copy fs.move | 0 1
path | .sendFile .sendfile .download | 0 | _send_file
ssrf | fetch node-fetch undici.fetch undici.request cross-fetch axios axios.get axios.post axios.put axios.patch axios.delete axios.head axios.request got got.get got.post got.stream request request.get request.post request-promise superagent.get superagent.post needle.get http.get https.get http.request https.request | 0
ssrf | needle | 1
ssrf | .get .post .put .patch .delete .head .request | 0 | _http_client
ssrf | .goto | 0 | _page_goto
redirect | .redirect | 0 1 | _redirects
redirect | .location | 0 | _res
redirect | .writeHead | 1 2 | _res
redirect | .setHeader .header .set | 1 | _res_location
redirect | Response NextResponse next/server.NextResponse | 1
redirect | next/server.NextResponse.redirect Response.redirect next/navigation.redirect next/navigation.permanentRedirect location.assign location.replace window.location.assign window.location.replace document.location.assign document.location.replace | 0
xss | .send .end .write | 0 | _sends_html
xss | document.write document.writeln | 0
xss | .insertAdjacentHTML | 1
xss | .html .append .prepend .after .before .replaceWith | 0 | _jquery
xml | libxmljs.parseXml libxmljs.parseXmlString libxmljs2.parseXml | 0 | _noent_js
nosql | .find .findOne .findOneAndUpdate .findOneAndDelete .updateOne .updateMany .deleteOne .deleteMany .countDocuments .exists | 0 | _collection | deep
"""


def _res(c) -> bool:
    return bool(_RES.search(c.recv_text))


def _res_location(c) -> bool:
    return _res(c) and _is_location(c)


def _send_file(c) -> bool:
    return _res(c) and _no_root(c)


def _noent_js(c) -> bool:
    return c.option(1, "noent") is True or c.option(1, "replaceEntities") is True


SINKS = {"py": _rows(_PY), "php": {n if "." in n else n.lower(): rows for n, rows in _rows(_PHP).items()}, "js": _rows(_JS_TEXT)}

# Assignments that are sinks in JavaScript: property name -> class.
SET_SINKS = {"innerHTML": "xss", "outerHTML": "xss", "srcdoc": "xss"}
LOCATION = re.compile(r"^(?:(?:window|document|self|top|parent)\.)?location(?:\.href)?$")
