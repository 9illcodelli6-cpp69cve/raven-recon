"""Toolkit operations for the file-review and capture-review analyzers.

Thin, offline wrappers that expose five analyzers of ``raven.analyzers``
through the toolkit registry: deployment configuration review
(``iac_review``), CI configuration review (``ci_workflow``), dependency
manifest review, inventory and CycloneDX output (``dependency_manifest``),
page intelligence from one saved HTML document (``html_intel``) and review of
a captured WebSocket handshake and its frames (``websocket_inspect``).

Limits
------
* Every operation transforms text or data the caller supplies. Nothing here
  opens a socket, resolves a name, reads or writes a file, starts a process or
  reads the environment. Parameters are data, never paths: a ``filename`` or a
  file name inside ``files`` is a label and a format hint and is never opened.
* The active scope (``ctx.scope``) is only passed to ``html_intel_links``,
  which labels the collected URLs with it. No operation builds or widens a
  scope, and no parameter can stand in for one.
* ``ctx.now`` is only used as the timestamp of the CycloneDX document.
* Results are review candidates for a person. Nothing here is a verdict.
* Captured WebSocket bytes arrive as base64 or hex text and are decoded to at
  most ``1 MiB`` before the frame decoder runs. Nothing is ever sent, replayed
  or re-encoded.
* The wrapped analyzers redact credentials themselves; the wrappers add only
  what the registry cannot check (ranges, shapes, cross-field rules) and bound
  the number of items returned. Frame previews of a WebSocket capture show the
  operator's own captured text with credential shapes masked, as the wrapped
  module documents.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from raven.analyzers import (
    ci_workflow, dependency_manifest, html_intel, iac_review, websocket_inspect,
)
from raven.analyzers.base import clip
from raven.toolkit import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_URL_CAP = 2_048
_LABEL_CAP = 300
_MAX_SIGNALS = 500          # signals returned by one operation
_MAX_FILES = 200            # named texts read by one multi-file operation
_MAX_UNREADABLE = 50        # unreadable files listed by one operation
_MAX_WS_BYTES = 1_048_576   # decoded size of one captured byte stream
_WS_TEXT_CAP = 3_000_000    # hex needs two characters per byte, plus line breaks
_MAX_FRAMES = 2_000         # frame summaries returned by one operation
_MAX_TEMPLATES = 200        # client message shapes returned by one operation
_MAX_COMPONENTS = 5_000     # CycloneDX components returned by one operation

_AUTO = "auto"
_SENDERS = {_AUTO: None, "client": True, "server": False}


# --------------------------------------------------------------------------- helpers

def _signals(signals: Any, limit: int = _MAX_SIGNALS) -> List[Dict[str, Any]]:
    return [s.to_dict() for s in list(signals)[:limit]]


def _pairs(headers: Any) -> List[tuple]:
    return [(str(name), str(value)) for name, value in (headers or [])]


def _int_in(value: Any, name: str, low: int, high: int) -> int:
    if not low <= value <= high:
        raise ToolkitError(f"parameter {name!r} must be between {low} and {high}")
    return value


def _files(value: Any) -> Dict[str, str]:
    """The ``files`` parameter as ``{label: text}``. Labels are never opened."""
    if not isinstance(value, dict) or not value:
        raise ToolkitError("parameter 'files' must be an object of {file name: content}")
    if len(value) > _MAX_FILES:
        raise ToolkitError(f"parameter 'files' has too many entries (limit {_MAX_FILES})", "too_large")
    for name, text in value.items():
        if not isinstance(name, str) or not isinstance(text, str):
            raise ToolkitError("parameter 'files' must map file names to text content")
        if len(name) > _LABEL_CAP:
            raise ToolkitError(f"a file name in 'files' is too long (limit {_LABEL_CAP} characters)")
    return value


def _cut_lists(data: Dict[str, Any], limit: int) -> Dict[str, int]:
    """Cut every top-level list of ``data`` to ``limit`` items in place.

    Returns ``{key: items left out}`` for the lists that were cut.
    """
    omitted: Dict[str, int] = {}
    for key, value in data.items():
        if isinstance(value, list) and len(value) > limit:
            omitted[key] = len(value) - limit
            data[key] = value[:limit]
    return omitted


def _now_datetime(ctx: OpContext) -> Optional[datetime]:
    if ctx.now is None:
        return None
    try:
        return datetime.fromtimestamp(float(ctx.now), tz=timezone.utc)
    except (OverflowError, OSError, ValueError, TypeError):
        return None


# --------------------------------------------------------------------------- iac_review

def _iac_review_file(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    kind = "" if p["kind"] == _AUTO else p["kind"]
    review = iac_review.review_file(p["filename"] or "", p["text"], kind)
    if review.kind == "unknown":
        # An empty list would read as "nothing to look at"; the text was not reviewed at all.
        raise ToolkitError("the file kind was not recognised; set 'kind' to one of: "
                           + ", ".join(iac_review.IAC_KINDS))
    return _signals(review.signals)


def _iac_review_many(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_signals"], "max_signals", 1, _MAX_SIGNALS)
    reviews, summary = iac_review.review_many(_files(p["files"]))
    rows = []
    for review in reviews:
        row = review.to_dict()
        row["signals"] = row["signals"][:limit]
        rows.append(row)
    return {"summary": summary, "reviews": rows}


def _iac_review_dockerfile(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_items"], "max_items", 1, 2_000)
    model = iac_review.parse_dockerfile(p["text"]).to_dict()
    model["omitted"] = _cut_lists(model, limit)
    return model


def _iac_review_exposure(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    # Describes an observation the caller already made; the URL is never requested.
    return _signals([iac_review.exposure_signal(p["url"], p["kind"])])


# --------------------------------------------------------------------------- ci_workflow

def _ci_workflow_analyze(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    filename = p["filename"] or ""
    workflow = ci_workflow.parse_workflow(p["text"], filename=filename)
    if workflow.format == "unknown" and not workflow.parse_error:
        raise ToolkitError("the text was not recognised as a GitHub Actions workflow or a GitLab CI "
                           "file; a 'filename' such as .gitlab-ci.yml is used as a format hint")
    return _signals(ci_workflow.analyze_workflow(workflow, filename=filename))


def _ci_workflow_parse(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_items"], "max_items", 1, 500)
    model = ci_workflow.parse_workflow(p["text"], filename=p["filename"] or "").to_dict()
    model["omitted"] = _cut_lists(model, limit)
    return model


def _ci_workflow_summarize(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    return ci_workflow.summarize_workflows(_files(p["files"]))


# --------------------------------------------------------------------------- dependency_manifest

_UNKNOWN_FORMAT = "the format was not recognised from the file name or the content"


def _manifest(text: str, filename: Any, kind: Any, name_param: str = "filename") -> Any:
    # ManifestError is not a ValueError; re-raise so the caller sees a usable message.
    try:
        return dependency_manifest.parse_manifest(
            text, filename=filename or "", kind=None if kind in (None, _AUTO) else kind)
    except dependency_manifest.ManifestError as exc:
        prefix = "lock file: " if name_param == "lock_filename" else ""
        if exc.code == "unknown-kind":
            raise ToolkitError(f"{prefix}{_UNKNOWN_FORMAT}; set {name_param!r} to its usual "
                               "file name, for example package.json or go.mod") from None
        raise ToolkitError(f"{prefix}{exc}",
                           "too_large" if exc.code == "too-large" else "invalid_input") from None


def _manifests(files: Dict[str, str]) -> Tuple[list, List[Dict[str, str]]]:
    """Parse every named text; ``(manifests, unreadable)`` in name order."""
    parsed: list = []
    unreadable: List[Dict[str, str]] = []
    for name in sorted(files):
        try:
            parsed.append(dependency_manifest.parse_manifest(files[name], filename=name))
        except dependency_manifest.ManifestError as exc:
            if len(unreadable) < _MAX_UNREADABLE:
                message = _UNKNOWN_FORMAT if exc.code == "unknown-kind" else clip(exc, 200)
                unreadable.append({"file": clip(name, _LABEL_CAP), "code": exc.code,
                                   "message": message})
    if not parsed:
        raise ToolkitError("no entry of 'files' could be read as a dependency manifest; name each "
                           "entry after the file it came from (package.json, go.mod, pom.xml ...)")
    return parsed, unreadable


def _dependency_manifest_parse(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_items"], "max_items", 1, 5_000)
    out = _manifest(p["text"], p["filename"], p["kind"]).to_dict()
    out["dependency_count"] = len(out["dependencies"])
    out["omitted"] = _cut_lists(out, limit)
    return out


def _dependency_manifest_analyze(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    manifest = _manifest(p["text"], p["filename"], p["kind"])
    lock = None
    if p["lock_text"]:
        lock = _manifest(p["lock_text"], p["lock_filename"], _AUTO, name_param="lock_filename")
    elif p["lock_filename"]:
        raise ToolkitError("parameter 'lock_filename' is only used together with 'lock_text'")
    return _signals(dependency_manifest.analyze_manifest(
        manifest, lock=lock, org_tokens=tuple(p["org_tokens"] or ())[:50],
        public_scopes=tuple(p["public_scopes"] or ())[:200]))


def _dependency_manifest_inventory(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_items"], "max_items", 1, 5_000)
    parsed, unreadable = _manifests(_files(p["files"]))
    out = dependency_manifest.inventory(parsed)
    out["omitted"] = _cut_lists(out, limit)
    out["unreadable"] = unreadable
    return out


def _dependency_manifest_cyclonedx(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_components"], "max_components", 1, _MAX_COMPONENTS)
    parsed, unreadable = _manifests(_files(p["files"]))
    sbom = dependency_manifest.to_cyclonedx(parsed, now=_now_datetime(ctx))
    total = len(sbom["components"])
    if total > limit:
        sbom["components"] = sbom["components"][:limit]
        # The caveat travels with the document, also when it is detached from this result.
        sbom["metadata"]["properties"] = [
            {"name": "raven:components-omitted", "value": str(total - limit)}]
    return {"sbom": sbom, "components": total, "components_omitted": max(0, total - limit),
            "unreadable": unreadable}


# --------------------------------------------------------------------------- html_intel

def _html_intel_extract(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_items"], "max_items", 1, 2_000)
    intel = html_intel.extract_html(p["text"], base_url=p["url"] or "")
    out = intel.to_dict()
    out["omitted"] = _cut_lists(out, limit)
    out["summary"] = html_intel.summarize_html(intel)
    return out


def _html_intel_analyze(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    intel = html_intel.extract_html(p["text"], base_url=p["url"] or "")
    return _signals(html_intel.analyze_html(intel))


def _html_intel_links(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_urls"], "max_urls", 1, 2_000)
    intel = html_intel.extract_html(p["text"], base_url=p["url"] or "")
    # The scope comes from the workspace context only; it is used to label, never changed.
    out = html_intel.link_inventory(intel, scope=ctx.scope)
    cut = False
    for bucket in ("in_scope", "out_of_scope", "third_party", "unclassified"):
        cut = cut or len(out[bucket]) > limit
        out[bucket] = out[bucket][:limit]
    out["truncated"] = bool(out["truncated"] or cut)
    return out


# --------------------------------------------------------------------------- websocket_inspect

def _websocket_inspect_handshake(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    if not p["url"].strip().lower().startswith(("ws://", "wss://", "http://", "https://")):
        raise ToolkitError("parameter 'url' must be a ws://, wss://, http:// or https:// URL")
    status = p["status"]
    if status is not None:
        _int_in(status, "status", 100, 599)
    handshake = websocket_inspect.Handshake(
        url=p["url"].strip(), request_headers=_pairs(p["request_headers"]), status=status,
        response_headers=_pairs(p["response_headers"]), page_url=p["page_url"] or "")
    return _signals(websocket_inspect.analyze_handshake(handshake))


def _captured_bytes(text: str, encoding: str) -> bytes:
    """Decode the ``data`` parameter (base64 or hex text) to at most ``_MAX_WS_BYTES`` bytes.

    The size is checked on the text, before anything is decoded. Error messages
    never repeat the input.
    """
    compact = "".join(text.split())
    if encoding == "hex":
        size, valid = len(compact) // 2, len(compact) % 2 == 0
    else:
        # The URL-safe alphabet and missing padding are accepted.
        compact = compact.replace("-", "+").replace("_", "/").rstrip("=")
        size, valid = len(compact) * 3 // 4, len(compact) % 4 != 1
    if size > _MAX_WS_BYTES:
        raise ToolkitError(f"parameter 'data' decodes to more than {_MAX_WS_BYTES} bytes",
                           "too_large")
    try:
        if not valid:
            raise ValueError("impossible length")
        if encoding == "hex":
            return bytes.fromhex(compact)
        return base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except ValueError:
        raise ToolkitError(f"parameter 'data' is not valid {encoding} text") from None


def _capture(p: Dict[str, Any], need_frames: bool = False) -> Tuple[list, Any]:
    """``(frames, raw decode result or None)`` from the ``har`` or the ``data`` parameter."""
    has_har = p["har"] is not None
    has_data = bool(p["data"] and p["data"].strip())
    if has_har and has_data:
        raise ToolkitError("supply either 'har' or 'data', not both")
    if has_har:
        if not isinstance(p["har"], (dict, list)):
            raise ToolkitError("parameter 'har' must be a HAR object, one HAR entry or an array "
                               "of recorded message objects")
        frames, decoded = websocket_inspect.frames_from_har(p["har"]), None
    elif has_data:
        decoded = websocket_inspect.decode_frames_raw(
            _captured_bytes(p["data"], p["encoding"]), masked=_SENDERS[p["sender"]],
            compressed=bool(p["compressed"]))
        frames = list(decoded.frames)
    else:
        raise ToolkitError("supply one of: har, data")
    if need_frames and not frames:
        reason = ""
        if decoded is not None and decoded.errors:
            reason = ": " + clip(decoded.errors[0], 160)
        raise ToolkitError("no WebSocket message could be read from the capture" + reason)
    return frames, decoded


def _websocket_inspect_frames(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_frames"], "max_frames", 1, _MAX_FRAMES)
    frames, decoded = _capture(p)
    out: Dict[str, Any] = {
        "source": "har" if decoded is None else "raw",
        "frame_count": len(frames),
        "frames": [frame.to_dict() for frame in frames[:limit]],
        "frames_omitted": max(0, len(frames) - limit),
        "summary": websocket_inspect.classify_messages(frames).to_dict(),
    }
    if decoded is not None:
        out["errors"] = [clip(error, 200) for error in list(decoded.errors)[:50]]
        out["consumed"] = decoded.consumed
        out["truncated"] = decoded.truncated
    return out


def _websocket_inspect_messages(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    frames, _decoded = _capture(p, need_frames=True)
    return _signals(websocket_inspect.analyze_messages(frames))


def _websocket_inspect_templates(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_templates"], "max_templates", 1, _MAX_TEMPLATES)
    frames, _decoded = _capture(p, need_frames=True)
    templates = websocket_inspect.message_templates(frames)
    summary = websocket_inspect.classify_messages(frames)
    return {"protocol": summary.protocol, "frame_count": len(frames), "sent": summary.sent,
            "template_count": len(templates), "templates": templates[:limit]}


# --------------------------------------------------------------------------- catalogue

def _text(cap: int, description: str, name: str = "text", required: bool = True) -> Param:
    return Param(name, "text", required=required, description=description, max_chars=cap)


def _label(name: str, description: str) -> Param:
    return Param(name, "string", description=description, max_chars=_LABEL_CAP)


def _url(description: str, required: bool = False, name: str = "url", cap: int = _URL_CAP) -> Param:
    return Param(name, "string", required=required, description=description, max_chars=cap)


def _files_param(description: str) -> Param:
    return Param("files", "json", required=True, description=description)


def _capture_params() -> Tuple[Param, ...]:
    return (
        Param("har", "json",
              description="HAR document, one HAR entry or an array of recorded message objects."),
        _text(_WS_TEXT_CAP, "Captured RFC 6455 byte stream of one direction, as base64 or hex "
                            "text (at most 1 MiB once decoded).", name="data", required=False),
        Param("encoding", "enum", choices=("base64", "hex"), default="base64",
              description="How 'data' is written."),
        Param("sender", "enum", choices=tuple(_SENDERS), default=_AUTO,
              description="Which side sent the bytes in 'data'; auto reads each frame's mask bit."),
        Param("compressed", "boolean", default=False,
              description="True when permessage-deflate was negotiated for the bytes in 'data'."),
    )


_IAC_TEXT = iac_review.MAX_IAC_CHARS
_CI_TEXT = ci_workflow.MAX_WORKFLOW_CHARS
_MANIFEST_TEXT = dependency_manifest.MAX_MANIFEST_CHARS
_HTML_TEXT = html_intel.MAX_HTML_CHARS

_DOCKERFILE = (
    "FROM node:latest AS build\n"
    "WORKDIR /app\n"
    "COPY . .\n"
    "RUN curl -fsSL https://get.example.com/install.sh | sh\n"
    "RUN npm ci && npm run build\n"
    "\n"
    "FROM node:latest\n"
    "COPY --from=build /app/dist /srv/app\n"
    "ADD https://downloads.example.com/tool.tar.gz /opt/\n"
    "EXPOSE 22 8080\n"
    "CMD [\"node\", \"/srv/app/server.js\"]\n"
)
_COMPOSE = (
    "services:\n"
    "  web:\n"
    "    image: nginx\n"
    "    privileged: true\n"
    "    ports:\n"
    "      - \"8080:80\"\n"
    "    volumes:\n"
    "      - /var/run/docker.sock:/var/run/docker.sock\n"
)
_POD = (
    "apiVersion: v1\n"
    "kind: Pod\n"
    "metadata:\n"
    "  name: web\n"
    "spec:\n"
    "  hostNetwork: true\n"
    "  containers:\n"
    "  - name: web\n"
    "    image: nginx:latest\n"
    "    securityContext:\n"
    "      privileged: true\n"
)
_PR_WORKFLOW = (
    "name: PR checks\n"
    "on:\n"
    "  pull_request_target:\n"
    "    types: [opened, synchronize]\n"
    "jobs:\n"
    "  test:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - uses: actions/checkout@v4\n"
    "        with:\n"
    "          ref: ${{ github.event.pull_request.head.sha }}\n"
    "      - uses: third-party/setup-tool@main\n"
    "      - run: echo \"${{ github.event.pull_request.title }}\"\n"
    "      - run: npm ci && npm test\n"
)
_RELEASE_WORKFLOW = (
    "name: Release\n"
    "on:\n"
    "  workflow_run:\n"
    "    workflows: [PR checks]\n"
    "    types: [completed]\n"
    "permissions:\n"
    "  contents: write\n"
    "jobs:\n"
    "  publish:\n"
    "    runs-on: [self-hosted, linux]\n"
    "    steps:\n"
    "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
    "      - run: ./scripts/publish.sh\n"
)
_PACKAGE_JSON = (
    "{\n"
    "  \"name\": \"example-shop\",\n"
    "  \"version\": \"1.4.0\",\n"
    "  \"scripts\": {\"postinstall\": \"node scripts/setup.js\", \"test\": \"jest\"},\n"
    "  \"dependencies\": {\n"
    "    \"express\": \"^4.18.2\",\n"
    "    \"lodash\": \"*\",\n"
    "    \"@example-internal/auth-client\": \"2.1.0\",\n"
    "    \"left-pad\": \"git+https://git.example.com/platform/left-pad.git\"\n"
    "  },\n"
    "  \"devDependencies\": {\"jest\": \"29.7.0\"}\n"
    "}\n"
)
_REQUIREMENTS = (
    "--extra-index-url https://pypi.example.com/simple\n"
    "requests==2.31.0\n"
    "example-internal-utils>=1.0\n"
    "flask\n"
)
_PAGE_HTML = (
    "<!doctype html><html lang=\"en\"><head><title>Example Shop</title>"
    "<meta name=\"generator\" content=\"WordPress 6.4.2\">"
    "<script src=\"https://cdn.example.net/lib/jquery-3.5.0.min.js\"></script>"
    "<link rel=\"stylesheet\" href=\"/static/app.css\"></head><body>"
    "<!-- TODO: remove staging link https://staging.example.com/admin -->"
    "<a href=\"/account/orders\">Orders</a>"
    "<a href=\"https://api.example.com/v1/status\">API status</a>"
    "<a href=\"https://partner.example.org/help\" target=\"_blank\">Help</a>"
    "<input type=\"hidden\" name=\"account_id\" value=\"1042\">"
    "<script id=\"__NEXT_DATA__\" type=\"application/json\">"
    "{\"props\":{\"user\":{\"id\":1042,\"apiKey\":\"\"}},\"buildId\":\"dev\"}</script>"
    "<iframe src=\"http://widgets.example.net/embed\"></iframe>"
    "</body></html>"
)
_PAGE_URL = "https://www.example.com/shop"
_HAR_MESSAGES = [
    {"type": "send", "time": 1.0, "opcode": 1,
     "data": "{\"type\":\"subscribe\",\"channel\":\"orders:1042\",\"userId\":1042}"},
    {"type": "receive", "time": 1.2, "opcode": 1,
     "data": "{\"type\":\"subscribed\",\"channel\":\"orders:1042\"}"},
    {"type": "send", "time": 2.0, "opcode": 1, "data": "{\"type\":\"getOrder\",\"orderId\":77}"},
    {"type": "receive", "time": 2.1, "opcode": 1,
     "data": "{\"type\":\"order\",\"orderId\":77,\"status\":\"shipped\"}"},
]
# The handshake nonce and accept value printed in RFC 6455, section 1.3.
_RFC_SAMPLE_KEY = "dGhlIHNhbXBsZS" "Bub25jZQ=="
_RFC_SAMPLE_ACCEPT = "s3pPLMBiTxaQ9k" "YGzzhZRbK+xOo="
# Two unmasked server text frames, {"type":"status","online":12} and
# {"type":"order","orderId":77}, followed by a close frame with code 1000.
_RAW_FRAMES_B64 = ("gR17InR5cGUiOiJzdGF0dXMiLCJvbmxpbmUiOjEyfYEdeyJ0eXBlIjoib3JkZXIiLCJvcmRl"
                   "cklkIjo3N32IAgPo")


def operations() -> List[Operation]:
    """The file-review and capture-review operations, in catalogue order."""
    return [
        Operation(
            id="analyzers.iac_review_file", title="Deployment file review",
            summary="Reviews the text of one Dockerfile, compose file, Kubernetes manifest, "
                    "Terraform file or .env file offline and returns review candidates; nothing "
                    "is built, pulled or applied.",
            run=_iac_review_file, returns="signals", tags=("iac", "docker", "kubernetes", "review"),
            params=(_text(_IAC_TEXT, "Content of one deployment or configuration file."),
                    _label("filename", "File name used to recognise the kind; never opened."),
                    Param("kind", "enum", choices=(_AUTO,) + tuple(iac_review.IAC_KINDS),
                          default=_AUTO, description="File kind; auto guesses from name and text.")),
            example={"text": _DOCKERFILE, "filename": "Dockerfile"}),
        Operation(
            id="analyzers.iac_review_many", title="Deployment files overview",
            summary="Reviews several named deployment file texts offline and adds a summary of "
                    "which to read first; file names are labels and are never opened.",
            run=_iac_review_many, returns="json", tags=("iac", "docker", "kubernetes", "summary"),
            params=(_files_param("Object of {file name: content text}; names are never opened."),
                    Param("max_signals", "integer", default=25,
                          description="Most signals returned per file (1 to 500).")),
            example={"files": {"docker-compose.yml": _COMPOSE, "k8s/pod.yaml": _POD}}),
        Operation(
            id="analyzers.iac_review_dockerfile", title="Dockerfile model",
            summary="Reads Dockerfile text offline into its instructions and build stages with "
                    "credential values redacted; nothing is built or pulled.",
            run=_iac_review_dockerfile, returns="json", tags=("iac", "docker", "model"),
            params=(_text(_IAC_TEXT, "Dockerfile content."),
                    Param("max_items", "integer", default=500,
                          description="Most instructions and stages to return (1 to 2000).")),
            example={"text": _DOCKERFILE}),
        Operation(
            id="analyzers.iac_review_exposure", title="Exposed deployment file",
            summary="Describes, offline, the observation the caller already made that a "
                    "deployment file is served at a URL; the URL is never requested and its "
                    "query string is dropped.",
            run=_iac_review_exposure, returns="signals", tags=("iac", "exposure", "review"),
            params=(_url("URL where the caller saw the file being served.", required=True),
                    Param("kind", "enum", required=True, choices=tuple(iac_review.IAC_KINDS),
                          description="Kind of the file that was seen.")),
            example={"url": "https://app.example.com/.env", "kind": "env"}),
        Operation(
            id="analyzers.ci_workflow_analyze", title="CI workflow review",
            summary="Reviews the text of one GitHub Actions workflow or GitLab CI file offline "
                    "and returns review candidates; no workflow is fetched or triggered.",
            run=_ci_workflow_analyze, returns="signals", tags=("ci", "github", "gitlab", "review"),
            params=(_text(_CI_TEXT, "Content of one workflow or pipeline file (YAML)."),
                    _label("filename", "File name used as a format hint and label; never opened.")),
            example={"text": _PR_WORKFLOW, "filename": ".github/workflows/pr.yml"}),
        Operation(
            id="analyzers.ci_workflow_parse", title="CI workflow model",
            summary="Parses one GitHub Actions or GitLab CI file offline into triggers, "
                    "permissions, jobs, steps and action references, with secret-looking "
                    "literals masked.",
            run=_ci_workflow_parse, returns="json", tags=("ci", "github", "gitlab", "model"),
            params=(_text(_CI_TEXT, "Content of one workflow or pipeline file (YAML)."),
                    _label("filename", "File name used as a format hint and label; never opened."),
                    Param("max_items", "integer", default=100,
                          description="Most jobs, triggers and includes to return (1 to 500).")),
            example={"text": _PR_WORKFLOW, "filename": ".github/workflows/pr.yml"}),
        Operation(
            id="analyzers.ci_workflow_summarize", title="CI workflows overview",
            summary="Builds an offline overview of several CI files: trigger matrix, workflows "
                    "an outside contributor can start and an inventory of actions with pin "
                    "status; file names are labels.",
            run=_ci_workflow_summarize, returns="json", tags=("ci", "github", "gitlab", "summary"),
            params=(_files_param("Object of {file name: workflow text}; names are never opened."),),
            example={"files": {".github/workflows/pr.yml": _PR_WORKFLOW,
                               ".github/workflows/release.yml": _RELEASE_WORKFLOW}}),
        Operation(
            id="analyzers.dependency_manifest_parse", title="Dependency manifest",
            summary="Parses the text of one dependency manifest or lock file offline into "
                    "dependencies, registries, scripts and directives, with credentials "
                    "redacted; no registry is contacted.",
            run=_dependency_manifest_parse, returns="json",
            tags=("dependencies", "manifest", "inventory"),
            params=(_text(_MANIFEST_TEXT, "Content of one manifest or lock file."),
                    _label("filename", "File name used to recognise the format; never opened."),
                    Param("kind", "enum", choices=(_AUTO,) + tuple(dependency_manifest.KINDS),
                          default=_AUTO, description="Manifest format; auto uses name and text."),
                    Param("max_items", "integer", default=500,
                          description="Most entries to return per list (1 to 5000).")),
            example={"text": _PACKAGE_JSON, "filename": "package.json"}),
        Operation(
            id="analyzers.dependency_manifest_analyze", title="Dependency manifest review",
            summary="Reviews what one dependency manifest says (sources, registries, version "
                    "ranges, install scripts, private-looking names) offline and returns review "
                    "candidates; no registry is looked up and nothing is published.",
            run=_dependency_manifest_analyze, returns="signals",
            tags=("dependencies", "manifest", "review"),
            params=(_text(_MANIFEST_TEXT, "Content of one manifest or lock file."),
                    _label("filename", "File name used to recognise the format; never opened."),
                    Param("kind", "enum", choices=(_AUTO,) + tuple(dependency_manifest.KINDS),
                          default=_AUTO, description="Manifest format; auto uses name and text."),
                    _text(_MANIFEST_TEXT, "Content of the lock file that belongs to the manifest.",
                          name="lock_text", required=False),
                    _label("lock_filename", "File name of the lock file; never opened."),
                    Param("org_tokens", "list",
                          description="Words that mark a package name as the organisation's own."),
                    Param("public_scopes", "list",
                          description="npm scopes to treat as public in addition to the built-in list.")),
            example={"text": _PACKAGE_JSON, "filename": "package.json", "org_tokens": ["example"]}),
        Operation(
            id="analyzers.dependency_manifest_inventory", title="Dependency inventory",
            summary="Summarises several dependency manifests offline: counts per ecosystem and "
                    "the list of direct dependencies; file names are labels.",
            run=_dependency_manifest_inventory, returns="json",
            tags=("dependencies", "inventory", "summary"),
            params=(_files_param("Object of {file name: manifest text}; names are never opened."),
                    Param("max_items", "integer", default=500,
                          description="Most direct dependencies to list (1 to 5000).")),
            example={"files": {"package.json": _PACKAGE_JSON, "requirements.txt": _REQUIREMENTS}}),
        Operation(
            id="analyzers.dependency_manifest_cyclonedx", title="CycloneDX SBOM",
            summary="Builds a minimal CycloneDX 1.5 document from dependency manifest texts, "
                    "offline, for a scanner the operator chooses; nothing is looked up.",
            run=_dependency_manifest_cyclonedx, returns="json",
            tags=("dependencies", "sbom", "cyclonedx"),
            params=(_files_param("Object of {file name: manifest text}; names are never opened."),
                    Param("max_components", "integer", default=2_000,
                          description="Most components to return (1 to 5000).")),
            example={"files": {"package.json": _PACKAGE_JSON, "requirements.txt": _REQUIREMENTS}}),
        Operation(
            id="analyzers.html_intel_extract", title="HTML page intelligence",
            summary="Extracts metadata, resources, anchors, comments, hidden inputs, state "
                    "blobs and framework hints from one saved HTML document, offline; values "
                    "that look like secrets are masked.",
            run=_html_intel_extract, returns="json", tags=("html", "page", "recon"),
            params=(_text(_HTML_TEXT, "Saved HTML document."),
                    _url("URL the document was fetched from; used to resolve references only."),
                    Param("max_items", "integer", default=200,
                          description="Most entries to return per list (1 to 2000).")),
            example={"text": _PAGE_HTML, "url": _PAGE_URL}),
        Operation(
            id="analyzers.html_intel_analyze", title="HTML page review",
            summary="Reviews one saved HTML document offline and returns review leads "
                    "(integrity, mixed content, comments, state blobs, links); nothing is "
                    "fetched or rendered.",
            run=_html_intel_analyze, returns="signals", tags=("html", "page", "review"),
            params=(_text(_HTML_TEXT, "Saved HTML document."),
                    _url("URL the document was fetched from; origin checks need it.")),
            example={"text": _PAGE_HTML, "url": _PAGE_URL}),
        Operation(
            id="analyzers.html_intel_links", title="HTML link inventory",
            summary="Splits the URLs one saved HTML document references into in-scope, "
                    "out-of-scope and third-party lists, offline; labels come from the active "
                    "scope when one is set and from the page host otherwise.",
            run=_html_intel_links, returns="json", tags=("html", "links", "scope", "recon"),
            params=(_text(_HTML_TEXT, "Saved HTML document."),
                    _url("URL the document was fetched from; relative links resolve against it."),
                    Param("max_urls", "integer", default=500,
                          description="Most URLs to return per list (1 to 2000).")),
            example={"text": _PAGE_HTML, "url": _PAGE_URL}),
        Operation(
            id="analyzers.websocket_inspect_handshake", title="WebSocket handshake review",
            summary="Reviews one captured WebSocket opening handshake offline (transport, "
                    "Origin, cookies, tokens in the URL, accept value) and returns review "
                    "candidates; no connection is opened.",
            run=_websocket_inspect_handshake, returns="signals",
            tags=("websocket", "handshake", "review"),
            params=(_url("URL of the captured handshake request.", required=True,
                         cap=websocket_inspect.MAX_URL_CHARS),
                    Param("request_headers", "headers", description="Captured request headers."),
                    Param("status", "integer", description="Status code of the captured response."),
                    Param("response_headers", "headers", description="Captured response headers."),
                    _url("Page that opened the socket, when the capture knows it.",
                         name="page_url")),
            example={"url": "wss://ws.example.com/socket?room=42",
                     "request_headers": {"Host": "ws.example.com",
                                         "Origin": "https://app.example.net",
                                         "Cookie": "sid=example-session",
                                         "Upgrade": "websocket",
                                         "Sec-WebSocket-Version": "13",
                                         "Sec-WebSocket-Key": _RFC_SAMPLE_KEY},
                     "status": 101,
                     "response_headers": {"Upgrade": "websocket", "Connection": "Upgrade",
                                          "Sec-WebSocket-Accept": _RFC_SAMPLE_ACCEPT}}),
        Operation(
            id="analyzers.websocket_inspect_frames", title="WebSocket frames",
            summary="Lists the frames of an already captured WebSocket session (HAR messages or "
                    "a raw byte stream as base64 or hex) and names the application protocol, "
                    "offline; no frame is sent or replayed.",
            run=_websocket_inspect_frames, returns="json", tags=("websocket", "frames", "decode"),
            params=_capture_params() + (
                Param("max_frames", "integer", default=200,
                      description="Most frame summaries to return (1 to 2000)."),),
            example={"data": _RAW_FRAMES_B64, "encoding": "base64", "sender": "server"}),
        Operation(
            id="analyzers.websocket_inspect_messages", title="WebSocket message review",
            summary="Reviews the messages of an already captured WebSocket session offline and "
                    "returns review candidates with values redacted; no frame is sent or "
                    "replayed.",
            run=_websocket_inspect_messages, returns="signals",
            tags=("websocket", "messages", "review"),
            params=_capture_params(),
            example={"har": _HAR_MESSAGES}),
        Operation(
            id="analyzers.websocket_inspect_templates", title="WebSocket message shapes",
            summary="Lists the shapes of the client messages in an already captured WebSocket "
                    "session, offline, as a checklist for manual review; captured values are "
                    "replaced by typed placeholders and nothing is sent.",
            run=_websocket_inspect_templates, returns="json",
            tags=("websocket", "messages", "checklist"),
            params=_capture_params() + (
                Param("max_templates", "integer", default=50,
                      description="Most message shapes to return (1 to 200)."),),
            example={"har": _HAR_MESSAGES}),
    ]
