"""Where outside data enters: request objects by framework, handler parameters, browser addresses."""
from __future__ import annotations

import re

from . import ir
from .pyfront import dotted

# What an attribute of a request object holds. "header" and "cookie" are values a victim's browser does not take from a link.
_PY = {**dict.fromkeys("args form values json data files view_args query_string GET POST FILES body query_params path_params params match_info query jsonrequest stream arguments raw_post media content raw_body".split(), "input"),
       "headers": "header", "META": "header", "environ": "header", "user_agent": "header", "referrer": "input", "cookies": "cookie", "COOKIES": "cookie"}
_JS = {**dict.fromkeys("query body params url originalUrl files file rawBody payload nextUrl querystring search searchParams pathParameters queryStringParameters multiValueQueryStringParameters rawQueryString".split(), "input"),
       "headers": "header", "rawHeaders": "header", "cookies": "cookie", "signedCookies": ""}
_CTX = {**dict.fromkeys("query params querystring search originalUrl url".split(), "input"), "headers": "header", "cookies": "cookie"}
_PHP = {**dict.fromkeys("query request attributes files".split(), "input"), "headers": "header", "server": "header", "cookies": "cookie"}
_PY_CALLS = {**dict.fromkeys("get_json get_data json form body post text read get_param get_media getlist stream multipart get_argument get_arguments get_query_argument get_body_argument".split(), "input"), "get_header": "header", "get_cookie": "cookie", "get_http_params": "input"}
_JS_CALLS = {**dict.fromkeys("json text formData param query arrayBuffer blob parts file saveRequestFiles valid queries parseBody".split(), "input"), "get": "header", "header": "header", "cookie": "cookie"}
_PHP_CALLS = {**dict.fromkeys("""input query get post all route file json getContent get_param get_params get_json_params get_body get_query_params get_body_params get_url_params get_file_params getQueryParams getParsedBody
    getUploadedFiles getVar getPost getGet getPostGet getGetPost getJSON getRawInput string str only except validated safe collect toArray getBody getQueryParam getBodyParam getParam get_post post_get getQuery getRequest any segment path_""".split(), "input"),
    "header": "header", "cookie": "cookie", "getHeader": "header", "getHeaderLine": "header", "getCookieParams": "cookie", "getCookie": "cookie", "userAgent": "header", "server": "header"}
_PHP_SAFE = frozenset("integer boolean float getInt getBoolean getAlnum getAlpha getDigits date enum user ip method isMethod ajax getClientIp getMethod session has filled ".split())
ATTRS = {"py": _PY, "js": _JS, "php": _PHP}
CALLS = {"py": _PY_CALLS, "js": _JS_CALLS, "php": _PHP_CALLS}
REQUEST_NAMES = {"py": frozenset(("request", "req")), "js": frozenset(("req", "request")), "php": frozenset(("$request", "$req"))}
_REQUEST_TYPES = re.compile(r"(?:^|[a-z_.])Request$|^Request$|^(?:IncomingMessage|NextApiRequest|NextRequest|FastifyRequest|HttpRequest|WP_REST_Request|ServerRequestInterface|RequestInterface|ExpressRequest)$")
_NUMBER_TYPES = frozenset("int float bool complex uuid uuid4 uuid1 uuid5 decimal date datetime time timedelta positiveint negativeint nonnegativeint conint objectid pydanticobjectid ipv4address ipv6address ipvanyaddress literal boolean integer "
                          "int64 int32 parseintpipe parseuuidpipe parseboolpipe parseenumpipe parsefloatpipe parseobjectidpipe".split())
SUPER = {"$_GET": "input", "$_POST": "input", "$_REQUEST": "input", "$_COOKIE": "cookie", "$_FILES": "file", "$_SERVER": "server", "$HTTP_RAW_POST_DATA": "input", "$argv": ""}
_SERVER = re.compile(r"^(?:HTTP_(?!HOST$)\w+|PHP_AUTH_\w+|CONTENT_TYPE)$")
_SERVER_URL = frozenset(("REQUEST_URI", "QUERY_STRING", "PHP_SELF", "PATH_INFO", "ORIG_PATH_INFO", "PATH_TRANSLATED", "HTTP_REFERER"))
BROWSER = {"location.search": "url", "location.hash": "url", "location.href": "own url", "document.referrer": "url", "document.URL": "own url", "document.documentURI": "own url", "window.name": "url", "document.baseURI": "own url"}
BROWSER_CALLS = {"useSearchParams": "url", "useParams": "url", "useLocation": "url"}
PHP_CALLS = {"get_query_var": "input", "getallheaders": "header", "apache_request_headers": "header", "file_get_contents_input": "input", "wp_get_raw_referer": "input", "wp_get_referer": "input"}
_VERBS = frozenset("get post put patch delete options head api_route route websocket websocket_route trace".split())
_PLAIN = frozenset(("", "str", "bytes", "list", "dict", "any", "string", "array", "object", "sequence", "tuple", "set", "iterable", "mapping", "unknown", "record", "constr", "emailstr", "anyurl", "httpurl", "anyhttpurl", "secretstr", "mixed", "json", "union", "iterator", "typing.any"))
_NOT_ROUTE = re.compile(r"^(?:mocker|patch|click|app\.task|celery|pytest)")


def clean_type(name: str) -> bool:
    return name.rpartition(".")[2].lower() in _NUMBER_TYPES


WEB = re.compile(r"^\s*(?:from|import)\s+(?:flask|django|rest_framework|fastapi|starlette|aiohttp|tornado|sanic|bottle|falcon|pyramid|odoo|openerp|quart|litestar|starlite|werkzeug|webob|webapp2|cherrypy|robyn|ninja|connexion|graphene|"
                 r"strawberry|ariadne|eve|hug|responder|blacksheep|emmett|masonite|http\.server|azure\.functions|functions_framework|channels)\b", re.M)


def web(unit: ir.Unit) -> bool:
    """A Python file that uses a web framework; elsewhere ``request`` may as well be one this program sends."""
    return unit.lang != "py" or any(WEB.match(f"import {v[0]}") for k, v in unit.uses.items() if k != "*") or any(WEB.match(f"import {m}") for m in unit.uses.get("*", ()))


def is_request(lang: str, name, type_: str) -> bool:
    """A parameter that is the framework's request object."""
    if type_:
        return bool(_REQUEST_TYPES.search(type_)) or name in REQUEST_NAMES[lang] and type_.rpartition(".")[2].lower() in _PLAIN
    return name in REQUEST_NAMES[lang]


def is_context(name, type_: str) -> bool:
    return name in ("ctx", "context", "c", "event") or type_ in ("Context", "ParameterizedContext", "RouterContext", "KoaContext", "APIGatewayProxyEvent", "APIGatewayEvent")


def server_key(key) -> str:
    """Kind of a ``$_SERVER`` entry; empty when the client has no hold on it."""
    if key is None:
        return ""
    return "input" if key in _SERVER_URL else "header" if _SERVER.match(key) else ""


def _mark(x) -> tuple:
    """``(dotted name, positional nodes, named nodes)`` of a decorator or attribute."""
    return (dotted(x.func), x.args, x.kw) if isinstance(x, ir.Call) else (dotted(x), [], {})


def _flask_types(path: str) -> dict:
    return {m[2]: (m[1] or "string").split("(")[0] for m in re.finditer(r"<(?:([\w.]+(?:\([^)>]*\))?):)?(\w+)>", path)}


def python_entry(unit: ir.Unit, func: ir.Func) -> tuple:
    """``({parameter: row}, html)``: what a route handler or resolver gets from outside. A row is ``(label, kind, clean)``:
    clean is "all" for a converted number, "path" when a slash cannot occur. ``html``: a returned text is a page."""
    rows, html = {}, False
    uses = " ".join(m for m, _ in (v for k, v in unit.uses.items() if k != "*"))
    fast = re.search(r"\b(?:fastapi|litestar|starlite|ninja)\b", uses) is not None
    names = [p for p in func.params if p.type not in ("self", "cls") and isinstance(p.name, str)]
    for mark in func.marks:
        name, args, kw = _mark(mark)
        last = name.rpartition(".")[2]
        if not isinstance(mark, ir.Call) or last not in _VERBS or _NOT_ROUTE.match(name):
            continue
        path = args[0] if args else kw.get("rule") or kw.get("path") or kw.get("route")
        text = path.value if isinstance(path, ir.Const) and isinstance(path.value, str) else ""
        if "odoo" in uses or name in ("http.route", "odoo.http.route"):
            kind = kw.get("type")
            html = not (isinstance(kind, ir.Const) and kind.value in ("json", "jsonrpc"))
            types = _flask_types(" ".join(p.value for p in (path.items if isinstance(path, ir.Seq) else [path]) if isinstance(p, ir.Const) and isinstance(p.value, str)))
            for p in names:
                t = types.get(p.name, "")
                if t == "int" or t.startswith("model"):
                    rows[p.name] = ("", "", "all")
                else:
                    rows[p.name] = (f"request parameter {p.name}", "input", "path" if t == "string" else "")
        elif fast:
            model = kw.get("response_class")
            html = html or "HTML" in dotted(model) if model is not None else html
            for p in names:
                row = _fast_param(unit, p, text)
                if row:
                    rows[p.name] = row
        else:
            if not text and not isinstance(path, ir.Cat):
                continue
            html = last == "route" or "flask" in uses or "sanic" not in uses
            html = html and not re.search(r"\b(?:bottle|sanic|aiohttp|quart_schema|flask_restful|flask_restx|robyn)\b", uses)
            types = _flask_types(text)
            for p in names:
                t = types.get(p.name)
                if t:
                    rows[p.name] = (f"path parameter {p.name}", "input", "all" if t in ("int", "float", "uuid", "any") else "" if t == "path" else "path")
    if not rows and func.params and len(func.params) > 2 and func.params[1].name in ("info", "_info") and (func.name.startswith("resolve") or func.name == "mutate"):
        for p in func.params[2:]:
            if not clean_type(p.type):
                rows[p.name] = (f"GraphQL argument {p.name}", "input", "")
    if not rows and func.cls and not func.static and all(_mark(m)[0] in ("api.model", "api.multi", "api.returns", "api.readonly", "api.model_create_multi") for m in func.marks) and not func.name.startswith("_") and func.cls.bases and func.cls.bases[0] in ("models.Model", "models.TransientModel", "models.AbstractModel") and "odoo" in uses:
        for p in names:
            if p.name not in ("vals", "values", "domain", "fields"):
                rows[p.name] = (f"RPC argument {p.name} of {func.cls.name}.{func.name}", "rpc", "")
    return rows, html


def _fast_param(unit, p, path: str):
    default = p.default
    head = _mark(default)[0].rpartition(".")[2] if isinstance(default, ir.Call) else ""
    meta = {_mark(m)[0].rpartition(".")[2] for m in p.marks if isinstance(m, (ir.Call, ir.Name, ir.Attr))}
    if head in ("Depends", "Security") or meta & {"Depends", "Security"}:
        return None
    if clean_type(p.type):
        return ("", "", "all")
    kind = "header" if "Header" in {head, *meta} else "cookie" if "Cookie" in {head, *meta} else "input"
    last = p.type.rpartition(".")[2]
    where = "path parameter" if "{" + p.name in path else "parameter"
    if last.lower() in _PLAIN or head in ("Query", "Path", "Body", "Form", "Header", "Cookie", "File") or meta & {"Query", "Path", "Body", "Form", "Header", "Cookie", "File"}:
        return (f"{where} {p.name}", kind, "path" if where == "path parameter" and "{" + p.name + ":path" not in path else "")
    if last == "UploadFile":
        return (f"uploaded file {p.name}", "upload", "")
    return (f"body {p.name}", kind, "model")


def js_entry(unit: ir.Unit, func: ir.Func, project=None) -> tuple:
    rows: dict = {}
    for p in func.params:
        for mark in p.marks:
            if not isinstance(mark, ir.Call):
                continue
            name, args, _ = _mark(mark)
            if name not in ("Query", "Body", "Param", "Headers", "Args", "UploadedFile", "UploadedFiles", "QueryParam", "PathParam", "BodyParam", "HeaderParam", "Arg", "MessageBody", "Cookies"):
                continue
            key = args[0].value if args and isinstance(args[0], ir.Const) else ""
            pipes = {_mark(a)[0] or dotted(a) for a in args[0 if not key else 1:] if not isinstance(a, (ir.Const, ir.Map))}
            kind = "header" if name.startswith("Header") else "cookie" if name == "Cookies" else "input"
            rows[_key(p)] = ("", "", "all") if any(clean_type(x) for x in pipes) else (f"@{name}({key!r})" if key else f"@{name}() {_key(p)}", kind, "")
    base = unit.file.rpartition("/")[2].split(".")[0]
    if base in ("page", "layout", "route") and func.params and unit.exports.get("default") in (func,) or base == "route" and func.name in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        for p in func.params:
            if isinstance(p.name, ir.Map):
                rows[_key(p)] = ("route props", "next", "")
            elif p.name in ("props", "context", "ctx"):
                rows[_key(p)] = ("route props", "next", "")
    if base in ("+page", "+server", "+layout") and func.params and (func.name in ("load", "GET", "POST", "PUT", "PATCH", "DELETE") or func.parent == "actions"):
        rows[_key(func.params[0])] = ("route props", "next", "")
    first = unit.body[0].value if unit.body and isinstance(unit.body[0], ir.Do) else None
    inner = func.body[0].value if func.body and isinstance(func.body[0], ir.Do) else None
    if any(isinstance(x, ir.Const) and x.value == "use server" for x in (first, inner)) and (inner is not None and isinstance(inner, ir.Const) or func.name in unit.exports):
        for p in func.params:
            rows.setdefault(_key(p), (f"server action argument {_key(p)}", "input", ""))
    if len(func.params) >= 2 and func.params[0].name in ("parent", "_parent", "root", "_root", "_", "__", "obj", "_obj", "source", "_source") and not func.params[1].marks \
            and (func.params[1].name in ("args", "_args") or isinstance(func.params[1].name, ir.Map)) and any(re.search(r"\b(?:Query|Mutation|resolvers?)\b", x) for x in unit.lines[:4000]):
        rows[_key(func.params[1])] = ("GraphQL arguments", "input", "")
    return rows, False


def _key(p) -> str:
    return p.name if isinstance(p.name, str) else f"{{{','.join(str(k.value) for k, _ in p.name.pairs if isinstance(k, ir.Const))}}}" if isinstance(p.name, ir.Map) else "[]"


def php_entry(unit: ir.Unit, func: ir.Func, project=None) -> tuple:
    rows, html = {}, False
    routed = any(isinstance(m, ir.Call) and isinstance(m.func, ir.Name) and m.func.id == "Route" for m in func.marks)
    if routed:
        for p in func.params:
            if not clean_type(p.type) and p.type.lower() in _PLAIN:
                rows[p.name] = (f"route parameter {p.name}", "input", "path")
    if project is not None and func.name in project.shortcodes and func.params:
        rows[func.params[0].name] = (f"shortcode attribute ({func.params[0].name})", "author", "")
        html = True
    return rows, html


param_key = _key
ENTRY = {"py": lambda unit, func, project: python_entry(unit, func), "js": js_entry, "php": php_entry}

def seeded(lang: str, text: str) -> bool:
    """Outside data can enter in this file."""
    return HINT[lang].search(text) is not None and (lang != "py" or WEB.search(text) is not None)


# Files without any of these words hold no outside data of their own.
HINT = {
    "py": re.compile(r"\brequest\b|\breq\.|\.route\(|@\w+\.(?:get|post|put|patch|delete|websocket|api_route)\(|get_argument|\binfo\b|odoo|HTTPRequestHandler"),
    "php": re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$GLOBALS\b|php://input|\$req(?:uest)?\b|Request\b|getallheaders|get_query_var|#\[Route|add_shortcode|->input->|filter_input|Input::|request\("),
    "js": re.compile(r"\breq\b|\brequest\b|\bctx\b|\bcontext\b|\blocation\b|searchParams|useSearchParams|useParams|useLocation|@(?:Query|Body|Param|Args|Headers|UploadedFile|MessageBody)\b|use server|referrer|"
                     r"\bwindow\.name\b|\bargs\b|['\"]message['\"]|\bsocket\b|\bevent\b|router\.query|document\.URL|formData|\binput\b"),
}
