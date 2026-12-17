"""Toolkit operations for the Request Lab helpers in ``raven.reqlab``.

Wrapped modules: ``http_raw``, ``curl``, ``encoders``, ``variables``,
``sequencer`` and ``textdiff``.  Every operation here converts, decodes,
compares or measures text the operator supplies and returns plain data.

Limits, by design:

* Nothing is sent.  No operation opens a socket, starts a process, reads or
  writes a file or reads the environment.  The ``curl`` operations translate
  between a curl command line, a structured request and raw HTTP text; curl is
  never run and ``@file`` arguments are only recorded.  The ``variables``
  operations render a request TEMPLATE and hand it back as data; sending stays
  with RAVEN's scoped sender, which checks scope again after rendering.
* Credential-bearing values are masked by default.  The conversion and render
  operations take ``redact`` (default true); with ``redact`` false they return
  the request exactly as the operator supplied it.
* ``ctx.scope`` is used only to label a rendered URL as in or out of scope.
  It is never built, widened or edited here.
* Results are measurements and review candidates for a human, never a verdict.
"""
from __future__ import annotations

import base64
from typing import Any, Dict, List, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import redact as _mask
from raven.importers.base import ImportedRequest, in_scope
from raven.reqlab import curl, encoders, http_raw, sequencer, textdiff, variables
from raven.toolkit import OpContext, Operation, Param

__all__ = ["operations"]

_GROUP = "reqlab"
_HTTP_TEXT_CHARS = 2_000_000
_URL_CHARS = 65_536
_LABEL_CHARS = 80
_FORM_VALUE_CHARS = 4_096
_MAX_VARIABLES = 2_000
_MAX_DIFF_OPS = 500
_SCHEMES = ("https", "http")
_EXPORT_FORMATS = (
    "curl_bash", "curl_cmd", "curl_powershell", "python_requests", "httpie",
    "fetch_js", "raw_http", "powershell_iwr",
)
_RENDERERS = ("unified", "side_by_side", "none")
# Names ``encoders.apply`` takes itself; a codec option may not shadow them.
_RESERVED_OPTIONS = frozenset({"codec_id", "data", "direction"})


# --------------------------------------------------------------------------- helpers

def _pairs(headers: Any) -> List[tuple]:
    """Header parameter (already coerced by the registry) as ``(name, value)`` tuples."""
    return [(str(name), str(value)) for name, value in (headers or ())]


def _header_dict(headers: Any) -> Dict[str, str]:
    """Headers as the mapping ``ImportedRequest`` uses; repeated names are merged."""
    merged: Dict[str, str] = {}
    for name, value in _pairs(headers):
        if name in merged:
            merged[name] += ("; " if name.lower() == "cookie" else ", ") + value
        else:
            merged[name] = value
    return merged


def _object(value: Any, label: str) -> Mapping:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _array(value: Any, label: str, *, minimum: int = 0, maximum: int = 0) -> list:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{label} must be a JSON array")
    if len(value) < minimum:
        raise ValueError(f"{label} needs at least {minimum} item(s)")
    if maximum and len(value) > maximum:
        raise ValueError(f"{label} has more than {maximum} items")
    return list(value)


def _label(value: Any) -> str:
    return str(value or "")[:_LABEL_CHARS]


def _clip_value(text: str) -> tuple:
    return (text[:_FORM_VALUE_CHARS], len(text) > _FORM_VALUE_CHARS)


# --------------------------------------------------------------------------- http_raw

def _http_parse_request(p: Dict[str, Any], ctx: OpContext) -> Any:
    request = http_raw.parse_request(p["text"], default_scheme=p["default_scheme"])
    return request.to_dict(redact=True, include_body=bool(p["include_body"]))


def _http_parse_response(p: Dict[str, Any], ctx: OpContext) -> Any:
    response = http_raw.parse_response(p["text"])
    out = response.to_dict(redact=True, include_body=bool(p["include_body"]))
    if p["include_body"]:
        out["decode_notes"] = list(response.decoded_body()[1])
    return out


def _http_diff_requests(p: Dict[str, Any], ctx: OpContext) -> Any:
    first = http_raw.parse_request(p["a"], default_scheme=p["default_scheme"])
    second = http_raw.parse_request(p["b"], default_scheme=p["default_scheme"])
    return http_raw.diff_requests(first, second, redact=True)


def _form_field(name: str, value: str, show: bool) -> Dict[str, Any]:
    hidden = not show and bool(value) and variables.looks_secret_name(name)
    text, cut = _clip_value(_mask(value, keep=0) if hidden else value)
    return {"name": name, "value": text, "redacted": hidden, "truncated": cut}


def _http_form_decode(p: Dict[str, Any], ctx: OpContext) -> Any:
    show = not p["redact"]
    media, _ = http_raw.parse_content_type(p["content_type"])
    if media.startswith("multipart/"):
        form = http_raw.parse_multipart(p["body"], p["content_type"])
        out = form.to_dict()
        for entry, part in zip(out["parts"], form.parts):
            if part.filename is None:
                # A plain field: show its text.  File parts stay metadata only.
                value = http_raw.body_text(part.headers, part.body, decode=False)
                field = _form_field(part.name or "", value, show)
                entry.update(value=field["value"], redacted=field["redacted"])
        out["kind"] = "multipart"
        return out
    fields = http_raw.parse_urlencoded(p["body"])
    return {"kind": "urlencoded", "count": len(fields),
            "fields": [_form_field(name, value, show) for name, value in fields]}


# --------------------------------------------------------------------------- curl

def _curl_parse(p: Dict[str, Any], ctx: OpContext) -> Any:
    return curl.parse_curl(p["command"], shell=p["shell"]).to_dict(redact=True)


def _curl_to_raw_http(p: Dict[str, Any], ctx: OpContext) -> Any:
    parsed = curl.parse_curl(p["command"], shell=p["shell"])
    return curl.to_raw_http(parsed, redact=bool(p["redact"]))


def _export(request: Mapping, fmt: str, hide: bool) -> str:
    if fmt.startswith("curl_"):
        return curl.to_curl(request, shell=fmt[len("curl_"):], redact=hide)
    writer = {
        "python_requests": curl.to_python_requests,
        "httpie": curl.to_httpie,
        "fetch_js": curl.to_fetch_js,
        "raw_http": curl.to_raw_http,
        "powershell_iwr": curl.to_powershell_iwr,
    }[fmt]
    return writer(request, redact=hide)


def _curl_from_request(p: Dict[str, Any], ctx: OpContext) -> Any:
    request = {"method": p["method"] or "GET", "url": p["url"],
               "headers": _pairs(p["headers"]), "body": p["body"]}
    return _export(request, p["format"], bool(p["redact"]))


def _curl_from_raw_http(p: Dict[str, Any], ctx: OpContext) -> Any:
    parsed = http_raw.parse_request(p["text"], default_scheme=p["default_scheme"])
    if not parsed.url:
        raise ValueError("the request has no Host header or absolute target, so its URL is unknown")
    headers = list(parsed.headers)
    body = parsed.body
    if http_raw.get_header(headers, "Transfer-Encoding") is not None:
        # curl frames the body itself: undo the transfer coding only.
        framing = [(n, v) for n, v in headers if n.lower() == "transfer-encoding"]
        body, _notes = http_raw.decode_body(framing, body)
        headers = http_raw.remove_header(headers, "Transfer-Encoding")
    headers = http_raw.remove_header(headers, "Content-Length")
    host = http_raw.get_header(headers, "Host")
    if host is not None and host.strip().lower() == urlsplit(parsed.url).netloc.lower():
        headers = http_raw.remove_header(headers, "Host")
    request = {"method": parsed.method, "url": parsed.url, "headers": headers,
               "body": body if body else None}
    return curl.to_curl(request, shell=p["shell"], redact=bool(p["redact"]))


# --------------------------------------------------------------------------- encoders

def _data_view(value: Any) -> Dict[str, Any]:
    if isinstance(value, bytes):
        return {"type": "bytes", "size": len(value), "text": encoders.to_text(value),
                "base64": base64.b64encode(value).decode("ascii")}
    return {"type": "text", "size": len(value), "text": value}


def _enc_apply(p: Dict[str, Any], ctx: OpContext) -> Any:
    options = dict(_object(p["options"], "options")) if p["options"] is not None else {}
    for key in options:
        if not isinstance(key, str) or key in _RESERVED_OPTIONS:
            raise ValueError("options holds a name that is not a codec option")
    result = encoders.apply(p["codec"], p["data"], direction=p["direction"], **options)
    out = _data_view(result)
    out.update(codec=p["codec"], direction=p["direction"])
    return out


def _enc_chain(p: Dict[str, Any], ctx: OpContext) -> Any:
    steps = _array(p["steps"], "steps", minimum=1, maximum=encoders.MAX_CHAIN_STEPS)
    return encoders.chain(p["data"], steps).to_dict()


def _enc_detect(p: Dict[str, Any], ctx: OpContext) -> Any:
    guesses = [guess.to_dict() for guess in encoders.detect(p["data"])]
    return {"count": len(guesses), "guesses": guesses,
            "hash_candidates": list(encoders.identify_hash(p["data"]))}


def _enc_smart_decode(p: Dict[str, Any], ctx: OpContext) -> Any:
    layers = p["max_layers"]
    if not 1 <= layers <= encoders.MAX_LAYERS:
        raise ValueError(f"max_layers must be between 1 and {encoders.MAX_LAYERS}")
    return encoders.smart_decode(p["data"], max_layers=layers).to_dict()


# --------------------------------------------------------------------------- variables

def _environment(p: Dict[str, Any], ctx: OpContext) -> variables.Environment:
    raw = _object(p["variables"], "variables") if p["variables"] is not None else {}
    if len(raw) > _MAX_VARIABLES:
        raise ValueError(f"variables holds more than {_MAX_VARIABLES} names")
    values: Dict[str, str] = {}
    for name, value in raw.items():
        if isinstance(value, bool):
            value = "true" if value else "false"
        elif value is None:
            value = ""
        elif not isinstance(value, (str, int, float)):
            raise ValueError("every variable value must be text, a number or a boolean")
        values[str(name)] = str(value)
    return variables.Environment(collection=values, secrets=tuple(p["secret_names"] or ()),
                                 now=ctx.now, seed=p["seed"])


def _var_render_template(p: Dict[str, Any], ctx: OpContext) -> Any:
    env = _environment(p, ctx)
    result = variables.render_template(p["template"], env, strict=bool(p["strict"]))
    out = result.to_dict(redact=bool(p["redact"]))
    out["names"] = variables.template_names(p["template"])
    return out


def _var_render_request(p: Dict[str, Any], ctx: OpContext) -> Any:
    env = _environment(p, ctx)
    template = ImportedRequest(method=p["method"] or "GET", url=p["url"],
                               headers=_header_dict(p["headers"]), body=p["body"])
    rendered = variables.render_request(template, env, strict=bool(p["strict"]),
                                        body_mode=p["body_mode"])
    out = rendered.to_dict(redact=bool(p["redact"]))
    out["sent"] = False                     # a rendered template, returned as data
    # Label only: the scoped sender decides again before anything leaves.
    out["url_in_scope"] = None if ctx.scope is None else bool(in_scope(rendered.request.url, ctx.scope))
    return out


def _var_extract(p: Dict[str, Any], ctx: OpContext) -> Any:
    specs = _array(p["extractors"], "extractors", minimum=1, maximum=variables.MAX_EXTRACTORS)
    extractors = [variables.Extractor.from_dict(spec) for spec in specs]
    result = variables.extract(extractors, status=p["status"], headers=_pairs(p["headers"]),
                               body=p["body"] or "", url=p["url"] or "")
    return result.to_dict(redact=bool(p["redact"]))


def _var_suggest(p: Dict[str, Any], ctx: OpContext) -> Any:
    found = variables.suggest_extractors(p["status"], _pairs(p["headers"]), p["body"])
    return {"count": len(found), "suggestions": [item.to_dict() for item in found]}


# --------------------------------------------------------------------------- sequencer

def _tokens(value: Any, label: str = "tokens") -> List[str]:
    if not value:
        raise ValueError(f"{label} must hold at least one token")
    return list(value)


def _report(p: Dict[str, Any], ctx: OpContext) -> sequencer.SequencerReport:
    issued = p["issued_at"]
    if issued is not None:
        issued = _array(issued, "issued_at")
    return sequencer.analyze_tokens(_tokens(p["tokens"]), label=_label(p["label"]),
                                    issued_at=issued, now=ctx.now)


def _seq_analyze(p: Dict[str, Any], ctx: OpContext) -> Any:
    return _report(p, ctx).to_dict()


def _seq_signals(p: Dict[str, Any], ctx: OpContext) -> Any:
    return _report(p, ctx).to_signals()


def _seq_compare(p: Dict[str, Any], ctx: OpContext) -> Any:
    result = sequencer.compare_samples(
        _tokens(p["a"], "a"), _tokens(p["b"], "b"),
        label_a=_label(p["label_a"]) or "a", label_b=_label(p["label_b"]) or "b")
    return result.to_dict()


def _seq_requirements(p: Dict[str, Any], ctx: OpContext) -> Any:
    rows = sequencer.estimate_bits_needed(p["bits_per_token"], alphabet_size=p["alphabet_size"])
    return {"count": len(rows), "requirements": [row.to_dict() for row in rows]}


# --------------------------------------------------------------------------- textdiff

def _diff_text(p: Dict[str, Any], ctx: OpContext) -> Any:
    diff = textdiff.diff_text(p["a"], p["b"], mode=p["mode"], context=p["context"],
                              ignore=tuple(p["ignore"] or ()), redact_secrets=bool(p["redact"]))
    out = diff.to_dict(max_ops=_MAX_DIFF_OPS)
    if p["render"] == "unified":
        out["rendered"] = textdiff.render_unified(diff)
    elif p["render"] == "side_by_side":
        out["rendered"] = textdiff.render_side_by_side(diff, width=p["width"])
    return out


def _diff_responses(p: Dict[str, Any], ctx: OpContext) -> Any:
    first = _object(p["a"], "a")
    second = _object(p["b"], "b")
    options = textdiff.ResponseDiffOptions(
        ignore_volatile=bool(p["ignore_volatile"]), mode=p["mode"], context=p["context"],
        minor_threshold=p["minor_threshold"], redact_secrets=bool(p["redact"]))
    return textdiff.diff_responses(first, second, options=options).to_dict()


def _diff_headers(p: Dict[str, Any], ctx: OpContext) -> Any:
    result = textdiff.diff_headers(_pairs(p["a"]), _pairs(p["b"]),
                                   ignore_volatile=bool(p["ignore_volatile"]))
    return result.to_dict()


def _diff_cluster(p: Dict[str, Any], ctx: OpContext) -> Any:
    responses = _array(p["responses"], "responses", minimum=1,
                       maximum=textdiff.MAX_CLUSTER_RESPONSES)
    groups = textdiff.cluster_responses(responses, threshold=p["threshold"])
    classes = []
    for members in groups:
        classes.append({"members": list(members), "size": len(members),
                        "fingerprint": textdiff.fingerprint_response(responses[members[0]])})
    return {"responses": len(responses), "count": len(classes), "classes": classes,
            "note": "Classes are a reading aid; membership is never a finding by itself."}


# --------------------------------------------------------------------------- catalogue

_REDACT = Param("redact", "boolean", default=True,
                description="Mask credential-bearing values; false returns them as supplied.")
_DEFAULT_SCHEME = Param("default_scheme", "enum", default="https", choices=_SCHEMES,
                        description="Scheme used to build the URL from the Host header.")
_SHELL_IN = Param("shell", "enum", default="auto", choices=("auto",) + tuple(curl.SHELLS),
                  description="How the command line is read (auto detects the shell dialect).")
_VARIABLES = Param("variables", "json", description="Object of variable names and values.")
_SECRET_NAMES = Param("secret_names", "list",
                      description="Variable names to treat as secrets in addition to the name heuristic.")
_STRICT = Param("strict", "boolean", default=False,
                description="Fail on unresolved placeholders instead of leaving them in place.")
_SEED = Param("seed", "integer",
              description="Seed that makes $uuid and $randomInt reproducible (default: fresh values).")
_MODE = Param("mode", "enum", default="line", choices=tuple(textdiff.MODES),
              description="Unit of comparison.")
_CONTEXT = Param("context", "integer", default=3,
                 description="Unchanged rows kept around a change (0 to 100000).")


def _example_tokens() -> List[str]:
    return ["ORD-%06d" % (1000 + 3 * step) for step in range(12)]


def operations() -> List[Operation]:
    """The Request Lab operations, in a stable order."""
    json_response_a = {"status": 200, "headers": {"Content-Type": "application/json"},
                       "body": "{\"user\":\"alice\",\"role\":\"user\"}"}
    json_response_b = {"status": 200, "headers": {"Content-Type": "application/json"},
                       "body": "{\"user\":\"bob\",\"role\":\"admin\"}"}
    return [
        # ------------------------------------------------------------------ http_raw
        Operation(
            id=f"{_GROUP}.http_raw_parse_request",
            title="Parse raw HTTP request",
            summary=("Parses one pasted raw HTTP/1.x request into method, URL, ordered headers, "
                     "body facts and neutral framing notes with credential values masked; "
                     "offline, nothing is sent."),
            run=_http_parse_request,
            params=(
                Param("text", "text", required=True, max_chars=_HTTP_TEXT_CHARS,
                      description="The raw request as pasted text."),
                Param("include_body", "boolean", default=False,
                      description=("Add the decoded body text (form fields are masked; "
                                   "JSON and other bodies are shown as supplied).")),
                _DEFAULT_SCHEME,
            ),
            tags=("http", "parse", "request", "repeater"),
            example={"text": ("POST /api/items?page=2 HTTP/1.1\r\nHost: example.com\r\n"
                              "Content-Type: application/json\r\nContent-Length: 15\r\n\r\n"
                              "{\"name\":\"demo\"}")},
        ),
        Operation(
            id=f"{_GROUP}.http_raw_parse_response",
            title="Parse raw HTTP response",
            summary=("Parses one pasted raw HTTP/1.x response into status, ordered headers, body "
                     "facts and neutral framing notes with credential values masked; offline, "
                     "nothing is sent."),
            run=_http_parse_response,
            params=(
                Param("text", "text", required=True, max_chars=_HTTP_TEXT_CHARS,
                      description="The raw response as pasted text."),
                Param("include_body", "boolean", default=False,
                      description="Add the body text with chunked and gzip/deflate codings undone."),
            ),
            tags=("http", "parse", "response"),
            example={"text": ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                              "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
                     "include_body": True},
        ),
        Operation(
            id=f"{_GROUP}.http_raw_diff_requests",
            title="Diff two raw HTTP requests",
            summary=("Compares two pasted raw HTTP requests by request line, headers and body "
                     "size and hash with credential values masked; offline, nothing is sent."),
            run=_http_diff_requests,
            params=(
                Param("a", "text", required=True, max_chars=_HTTP_TEXT_CHARS,
                      description="The first raw request."),
                Param("b", "text", required=True, max_chars=_HTTP_TEXT_CHARS,
                      description="The second raw request."),
                _DEFAULT_SCHEME,
            ),
            tags=("http", "diff", "request"),
            example={"a": "GET /orders/1001 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
                     "b": ("GET /orders/1002 HTTP/1.1\r\nHost: example.com\r\n"
                           "Accept: application/json\r\n\r\n")},
        ),
        Operation(
            id=f"{_GROUP}.http_raw_form_decode",
            title="Decode form body",
            summary=("Decodes a supplied urlencoded or multipart/form-data body into its fields, "
                     "masking values of credential-named fields by default; offline, nothing is "
                     "sent."),
            run=_http_form_decode,
            params=(
                Param("body", "text", required=True, max_chars=_HTTP_TEXT_CHARS,
                      description="The form body as text."),
                Param("content_type", "string", default="application/x-www-form-urlencoded",
                      max_chars=1_024,
                      description="Content-Type value; a multipart type must carry the boundary."),
                _REDACT,
            ),
            tags=("http", "form", "decode"),
            example={"body": "q=recon+notes&page=2&lang=en%2Dgb"},
        ),
        # ------------------------------------------------------------------ curl
        Operation(
            id=f"{_GROUP}.curl_parse",
            title="Parse curl command",
            summary=("Translates one pasted curl command into a structured request with "
                     "credential values masked and warnings for options that were not mapped; "
                     "offline, curl is never run and nothing is sent."),
            run=_curl_parse,
            params=(
                Param("command", "text", required=True, max_chars=curl.MAX_COMMAND_CHARS,
                      description="One curl command line (bash, cmd or PowerShell form)."),
                _SHELL_IN,
            ),
            tags=("curl", "parse", "request"),
            example={"command": ("curl -X POST 'https://example.com/api/items' "
                                 "-H 'Content-Type: application/json' "
                                 "--data-raw '{\"name\":\"demo\"}'")},
        ),
        Operation(
            id=f"{_GROUP}.curl_to_raw_http",
            title="curl command to raw HTTP",
            summary=("Converts a curl command the operator supplied into raw HTTP/1.1 request "
                     "text; credential values become placeholders unless redact is false, in "
                     "which case they are kept as supplied; offline, curl is never run and "
                     "nothing is sent."),
            run=_curl_to_raw_http,
            params=(
                Param("command", "text", required=True, max_chars=curl.MAX_COMMAND_CHARS,
                      description="One curl command line (reqlab.curl_parse lists unmapped options)."),
                _SHELL_IN,
                _REDACT,
            ),
            returns="text",
            tags=("curl", "convert", "http"),
            example={"command": ("curl 'https://example.com/api/items?page=2' "
                                 "-H 'Accept: application/json'")},
        ),
        Operation(
            id=f"{_GROUP}.curl_from_request",
            title="Request to command or snippet",
            summary=("Writes a structured request the operator supplied as a curl command, raw "
                     "HTTP text or a code snippet for a report; credential values become "
                     "placeholders unless redact is false; offline, the text is only returned, "
                     "never executed or sent."),
            run=_curl_from_request,
            params=(
                Param("url", "string", required=True, max_chars=_URL_CHARS,
                      description="Absolute request URL."),
                Param("method", "string", default="GET", max_chars=64,
                      description="HTTP method."),
                Param("headers", "headers", description="Request headers."),
                Param("body", "text", max_chars=_HTTP_TEXT_CHARS, description="Request body text."),
                Param("format", "enum", default="curl_bash", choices=_EXPORT_FORMATS,
                      description="Output form."),
                _REDACT,
            ),
            returns="text",
            tags=("curl", "export", "report"),
            example={"method": "POST", "url": "https://example.com/api/items",
                     "headers": {"Content-Type": "application/json"},
                     "body": "{\"name\":\"demo\"}", "format": "curl_bash"},
        ),
        Operation(
            id=f"{_GROUP}.curl_from_raw_http",
            title="Raw HTTP to curl command",
            summary=("Converts a raw HTTP request the operator supplied into a curl command "
                     "line; credential values become placeholders unless redact is false; "
                     "offline, the command is only returned, never executed or sent."),
            run=_curl_from_raw_http,
            params=(
                Param("text", "text", required=True, max_chars=_HTTP_TEXT_CHARS,
                      description="The raw request as pasted text (it needs a Host header)."),
                Param("shell", "enum", default="bash", choices=tuple(curl.SHELLS),
                      description="Shell the command is written for."),
                _DEFAULT_SCHEME,
                _REDACT,
            ),
            returns="text",
            tags=("curl", "convert", "http"),
            example={"text": ("POST /api/items HTTP/1.1\r\nHost: example.com\r\n"
                              "Content-Type: application/json\r\nContent-Length: 15\r\n\r\n"
                              "{\"name\":\"demo\"}")},
        ),
        # ------------------------------------------------------------------ encoders
        Operation(
            id=f"{_GROUP}.encoders_apply",
            title="Encode or decode",
            summary=("Runs one codec (URL, HTML, Base-N, hex, escapes, compression, digests and "
                     "more) on supplied data in one direction; offline, nothing is sent."),
            run=_enc_apply,
            params=(
                Param("codec", "enum", required=True, choices=tuple(encoders.CODECS),
                      description="Codec id."),
                Param("data", "text", required=True, max_chars=encoders.MAX_INPUT,
                      description="The value to transform."),
                Param("direction", "enum", default="encode", choices=("encode", "decode"),
                      description="encode or decode (digests are one-way)."),
                Param("options", "json",
                      description="Object of codec options, for example {\"upper\": true} for hex."),
            ),
            tags=("encode", "decode", "decoder"),
            example={"codec": "base64", "data": "hello world"},
        ),
        Operation(
            id=f"{_GROUP}.encoders_chain",
            title="Codec chain",
            summary=("Runs a list of codec steps in order on supplied data and records every "
                     "intermediate value; offline, nothing is sent."),
            run=_enc_chain,
            params=(
                Param("data", "text", required=True, max_chars=encoders.MAX_INPUT,
                      description="The value to transform."),
                Param("steps", "json", required=True,
                      description=("Array of steps: \"codec\", \"codec:decode\" or "
                                   "{\"codec\", \"direction\", \"params\"}; at most 16.")),
            ),
            tags=("encode", "decode", "pipeline"),
            example={"data": "hello world", "steps": ["base64", "url_component"]},
        ),
        Operation(
            id=f"{_GROUP}.encoders_detect",
            title="Detect encodings",
            summary=("Ranks the encodings a supplied value plausibly carries and names hash "
                     "formats of the same shape, as heuristics for review; offline, nothing is "
                     "sent or cracked."),
            run=_enc_detect,
            params=(
                Param("data", "text", required=True, max_chars=encoders.MAX_INPUT,
                      description="The value to inspect."),
            ),
            tags=("detect", "encoding", "heuristic"),
            example={"data": "JTdCJTIyYSUyMiUzQTElN0Q="},
        ),
        Operation(
            id=f"{_GROUP}.encoders_smart_decode",
            title="Smart decode",
            summary=("Peels confident encoding layers off a supplied value one at a time and "
                     "records each layer; offline, nothing is sent."),
            run=_enc_smart_decode,
            params=(
                Param("data", "text", required=True, max_chars=encoders.MAX_INPUT,
                      description="The value to decode."),
                Param("max_layers", "integer", default=8,
                      description="Most layers to peel (1 to 16)."),
            ),
            tags=("decode", "layers", "decoder"),
            example={"data": "JTdCJTIyYSUyMiUzQTElN0Q="},
        ),
        # ------------------------------------------------------------------ variables
        Operation(
            id=f"{_GROUP}.variables_extract",
            title="Extract variables from a response",
            summary=("Evaluates named extractors (JSONPath, safe regex, header, cookie and more) "
                     "against one captured response the operator supplies, masking secret values "
                     "by default; offline, nothing is sent."),
            run=_var_extract,
            params=(
                Param("extractors", "json", required=True,
                      description=("Array of {\"name\", \"source\", \"expression\", ...} objects; "
                                   "sources include body-json, body-regex, header, cookie, status.")),
                Param("body", "text", max_chars=variables.MAX_INPUT_CHARS,
                      description="Captured response body."),
                Param("headers", "headers", description="Captured response headers."),
                Param("status", "integer", default=200, description="Captured status code."),
                Param("url", "string", max_chars=_URL_CHARS,
                      description="URL of the captured response (for the url source)."),
                _REDACT,
            ),
            tags=("variables", "extract", "chaining"),
            example={"extractors": [{"name": "order_id", "source": "body-json",
                                     "expression": "$.data.id"},
                                    {"name": "kind", "source": "header",
                                     "expression": "Content-Type"}],
                     "status": 200, "headers": {"Content-Type": "application/json"},
                     "body": "{\"data\":{\"id\":4711}}"},
        ),
        Operation(
            id=f"{_GROUP}.variables_render_template",
            title="Render text template",
            summary=("Fills {{name}} placeholders in supplied text from supplied variables and "
                     "returns the text as data with secret values masked by default; offline, "
                     "nothing is sent."),
            run=_var_render_template,
            params=(
                Param("template", "text", required=True, max_chars=1_000_000,
                      description="Text with {{name}} placeholders."),
                _VARIABLES, _SECRET_NAMES, _STRICT, _SEED, _REDACT,
            ),
            tags=("variables", "template", "render"),
            example={"template": "GET {{base_url}}/orders/{{order_id}}?page={{page|1}}",
                     "variables": {"base_url": "https://example.com", "order_id": "4711"}},
        ),
        Operation(
            id=f"{_GROUP}.variables_render_request",
            title="Render request template",
            summary=("Fills {{name}} placeholders in a request TEMPLATE (URL, header values, "
                     "body) with contextual encoding and returns the rendered request as data "
                     "with secret values masked by default; offline, the request is not sent."),
            run=_var_render_request,
            params=(
                Param("url", "string", required=True, max_chars=_URL_CHARS,
                      description="URL template."),
                Param("method", "string", default="GET", max_chars=64,
                      description="HTTP method (not templated)."),
                Param("headers", "headers", description="Header templates (names are not templated)."),
                Param("body", "text", max_chars=_HTTP_TEXT_CHARS, description="Body template."),
                _VARIABLES, _SECRET_NAMES,
                Param("body_mode", "enum", default="auto", choices=tuple(variables.BODY_MODES),
                      description="How substituted values are encoded in the body."),
                _STRICT, _SEED, _REDACT,
            ),
            tags=("variables", "template", "request"),
            example={"method": "POST", "url": "{{base_url}}/orders/{{order_id}}/notes?q={{q|a b}}",
                     "headers": {"Content-Type": "application/json"},
                     "body": "{\"note\":\"{{note}}\"}",
                     "variables": {"base_url": "https://example.com", "order_id": "4711",
                                   "note": "checked"}},
        ),
        Operation(
            id=f"{_GROUP}.variables_suggest_extractors",
            title="Suggest extractors",
            summary=("Proposes extractor definitions (names and expressions only, never values) "
                     "for one captured response as review aids; offline, nothing is sent."),
            run=_var_suggest,
            params=(
                Param("body", "text", required=True, max_chars=variables.MAX_INPUT_CHARS,
                      description="Captured response body."),
                Param("headers", "headers", description="Captured response headers."),
                Param("status", "integer", default=200, description="Captured status code."),
            ),
            tags=("variables", "extract", "suggest"),
            example={"status": 201,
                     "headers": {"Content-Type": "application/json", "Location": "/orders/991"},
                     "body": "{\"data\":{\"id\":4711}}"},
        ),
        # ------------------------------------------------------------------ sequencer
        Operation(
            id=f"{_GROUP}.sequencer_analyze",
            title="Token sample report",
            summary=("Measures a sample of already-collected tokens (structure, per-position "
                     "entropy, sequences, duplicates, bit-level tests) and gives a cautious "
                     "rating without echoing raw tokens; offline, nothing is collected or sent."),
            run=_seq_analyze,
            params=(
                Param("tokens", "list", required=True,
                      description="Tokens in issue order (array, or one per line)."),
                Param("label", "string", max_chars=_LABEL_CHARS, description="Name of the sample."),
                Param("issued_at", "json",
                      description="Optional array with one epoch-seconds timestamp per token."),
            ),
            tags=("tokens", "entropy", "statistics"),
            example={"tokens": _example_tokens(), "label": "order numbers"},
        ),
        Operation(
            id=f"{_GROUP}.sequencer_signals",
            title="Token sample signals",
            summary=("Turns the measurements of an already-collected token sample into review "
                     "signals (candidates for a human, not verdicts); offline, nothing is "
                     "collected or sent."),
            run=_seq_signals,
            params=(
                Param("tokens", "list", required=True,
                      description="Tokens in issue order (array, or one per line)."),
                Param("label", "string", max_chars=_LABEL_CHARS, description="Name of the sample."),
                Param("issued_at", "json",
                      description="Optional array with one epoch-seconds timestamp per token."),
            ),
            returns="signals",
            tags=("tokens", "signals", "review"),
            example={"tokens": _example_tokens()},
        ),
        Operation(
            id=f"{_GROUP}.sequencer_compare",
            title="Compare token samples",
            summary=("Contrasts two already-collected token samples (shared constants, per-sample "
                     "constants, varying positions) with per-sample parts redacted; offline, "
                     "nothing is collected or sent."),
            run=_seq_compare,
            params=(
                Param("a", "list", required=True, description="First sample, in issue order."),
                Param("b", "list", required=True, description="Second sample, in issue order."),
                Param("label_a", "string", default="a", max_chars=_LABEL_CHARS,
                      description="Name of the first sample."),
                Param("label_b", "string", default="b", max_chars=_LABEL_CHARS,
                      description="Name of the second sample."),
            ),
            tags=("tokens", "compare", "structure"),
            example={"a": ["acct17-0a1f", "acct17-9c3e", "acct17-77b0", "acct17-e2d4"],
                     "b": ["acct42-51aa", "acct42-0f9d", "acct42-c6e1", "acct42-3b78"],
                     "label_a": "first account", "label_b": "second account"},
        ),
        Operation(
            id=f"{_GROUP}.sequencer_requirements",
            title="Sample size requirements",
            summary=("States how many tokens and bits each sequencer check needs for a given "
                     "token size; offline arithmetic, nothing is sent."),
            run=_seq_requirements,
            params=(
                Param("bits_per_token", "number", default=0,
                      description="Varying decoded bits one token contributes (0 leaves counts open)."),
                Param("alphabet_size", "integer", default=0,
                      description="Distinct characters per position (16 for hex)."),
            ),
            tags=("tokens", "statistics", "planning"),
            example={"bits_per_token": 128, "alphabet_size": 16},
        ),
        # ------------------------------------------------------------------ textdiff
        Operation(
            id=f"{_GROUP}.textdiff_text",
            title="Diff two texts",
            summary=("Compares two supplied texts by line, word or character with optional "
                     "masking of per-request noise and of credential-shaped values; offline, "
                     "nothing is sent."),
            run=_diff_text,
            params=(
                Param("a", "text", required=True, max_chars=2 * textdiff.MAX_TEXT_CHARS,
                      description="First (old) text."),
                Param("b", "text", required=True, max_chars=2 * textdiff.MAX_TEXT_CHARS,
                      description="Second (new) text."),
                _MODE, _CONTEXT,
                Param("ignore", "list",
                      description="Any of: volatile, whitespace, case."),
                Param("redact", "boolean", default=True,
                      description="Mask credential-shaped values before comparing."),
                Param("render", "enum", default="unified", choices=_RENDERERS,
                      description="Text view added to the result as 'rendered'."),
                Param("width", "integer", default=160,
                      description="Columns of the side_by_side view (clamped to 60..400)."),
            ),
            tags=("diff", "text", "comparer"),
            example={"a": "user: alice\nrole: user\nplan: free\n",
                     "b": "user: alice\nrole: admin\nplan: free\n"},
        ),
        Operation(
            id=f"{_GROUP}.textdiff_responses",
            title="Diff two captured responses",
            summary=("Compares two already-captured responses (status, headers, JSON, HTML or "
                     "text body) and reports how much they differ as a measurement for review, "
                     "not an access-control verdict; offline, nothing is sent."),
            run=_diff_responses,
            params=(
                Param("a", "json", required=True,
                      description="First response: {\"status\", \"headers\", \"body\"}."),
                Param("b", "json", required=True,
                      description="Second response: {\"status\", \"headers\", \"body\"}."),
                Param("ignore_volatile", "boolean", default=True,
                      description="Ignore per-request noise (dates, request ids, tokens)."),
                _MODE, _CONTEXT,
                Param("minor_threshold", "number", default=0.9,
                      description="Body similarity (0 to 1) at or above which differences are minor."),
                Param("redact", "boolean", default=True,
                      description="Mask credential-shaped values in the result."),
            ),
            tags=("diff", "response", "comparer"),
            example={"a": json_response_a, "b": json_response_b},
        ),
        Operation(
            id=f"{_GROUP}.textdiff_headers",
            title="Diff two header sets",
            summary=("Compares two supplied header sets case-insensitively and order-"
                     "insensitively with credential values redacted; offline, nothing is sent."),
            run=_diff_headers,
            params=(
                Param("a", "headers", required=True, description="First header set."),
                Param("b", "headers", required=True, description="Second header set."),
                Param("ignore_volatile", "boolean", default=True,
                      description="Suppress headers that differ on every response (Date, ETag, ...)."),
            ),
            tags=("diff", "headers", "comparer"),
            example={"a": {"Content-Type": "text/html", "Cache-Control": "no-store"},
                     "b": {"Content-Type": "application/json", "X-Frame-Options": "DENY"}},
        ),
        Operation(
            id=f"{_GROUP}.textdiff_cluster",
            title="Group captured responses",
            summary=("Groups already-captured responses of a finished run into approximate "
                     "behavioural classes with a hash-only fingerprint per class as a reading "
                     "aid; offline, nothing is sent."),
            run=_diff_cluster,
            params=(
                Param("responses", "json", required=True,
                      description="Array of {\"status\", \"headers\", \"body\"} objects (at most 2000)."),
                Param("threshold", "number", default=0.9,
                      description="Likeness (0 to 1) needed to join an existing class."),
            ),
            tags=("cluster", "response", "triage"),
            example={"responses": [
                {"status": 200, "headers": {"Content-Type": "text/plain"},
                 "body": "welcome back to your account overview"},
                {"status": 403, "headers": {"Content-Type": "text/plain"}, "body": "Forbidden"},
                {"status": 200, "headers": {"Content-Type": "text/plain"},
                 "body": "welcome back to your account overview"},
            ]},
        ),
    ]
