"""Toolkit operations for the reconnaissance analyzers.

Thin, offline wrappers that expose the surface-mapping analyzers of
``raven.analyzers`` through the toolkit registry: JavaScript endpoints, source
maps, DOM sinks, HTML forms, GraphQL, API schema inference, JSON diffing,
parameter ranking, endpoint graphs, surface diffs, technology and WAF
fingerprints, takeover indicators, cloud asset references, DNS mail records,
discovery files, mobile configuration, Solidity review, word lists and
de-duplication.

Limits
------
* Every operation transforms text or data the caller supplies. Nothing here
  opens a socket, resolves a name, reads or writes a file, starts a process or
  reads the environment. Parameters are data, never paths: a ``filename`` or a
  file name inside ``files`` is a label and is never opened.
* The active scope (``ctx.scope``) is only passed through to wrapped functions
  that filter or label with it. No operation builds or widens a scope.
* Results are review candidates for a person. Nothing here is a verdict.
* The wrappers add only what the registry cannot check (ranges, shapes,
  cross-field rules) and bound the number of items returned.
* ``sourcemap_reference`` masks URL credentials itself, because the wrapped
  reference keeps the URL as written.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone
from functools import reduce
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from raven.analyzers import (
    api_schema, cloud_assets, dedupe, dns_mail, dom_sinks, endpoint_graph,
    graphql_intel, html_forms, js_endpoints, json_diff, mobile_manifest,
    param_miner, robots_sitemap, solidity_lint, sourcemap, surface_diff,
    takeover, tech_fingerprint, waf_detect, wordlist_builder,
)
from raven.analyzers.base import MAX_INPUT_CHARS as _TEXT_CAP, redact
from raven.toolkit import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_URL_CAP = 2_048
_LABEL_CAP = 300
_MAX_SIGNALS = 500          # signals returned by one operation
_MAX_ROWS = 500             # inventory rows returned by one operation
_MAX_SAMPLES = 500          # JSON samples merged by the api_schema operations
_MAX_ITEMS = 20_000         # observations / request items read by one operation
_MAX_FILES = 50             # discovery files read by one operation

# Query parameter names whose value is masked in a source map reference URL.
_CREDENTIAL_WORDS = ("token", "secret", "passw", "pwd", "auth", "session", "sig", "key",
                     "credential", "jwt", "code")


# --------------------------------------------------------------------------- helpers

def _signals(signals: Any) -> List[Dict[str, Any]]:
    return [s.to_dict() for s in list(signals)[:_MAX_SIGNALS]]


def _dicts(items: Any, limit: int = _MAX_ROWS) -> List[Any]:
    return [item.to_dict() for item in list(items)[:limit]]


def _pairs(headers: Any) -> List[tuple]:
    return [(str(name), str(value)) for name, value in (headers or [])]


def _int_in(value: Any, name: str, low: int, high: int) -> int:
    if not low <= value <= high:
        raise ToolkitError(f"parameter {name!r} must be between {low} and {high}")
    return value


def _sequence(value: Any, name: str, limit: int = _MAX_ITEMS) -> list:
    if not isinstance(value, list):
        raise ToolkitError(f"parameter {name!r} must be a JSON array")
    if len(value) > limit:
        raise ToolkitError(f"parameter {name!r} has too many items (limit {limit})", "too_large")
    return value


def _now_datetime(ctx: OpContext) -> Optional[datetime]:
    if ctx.now is None:
        return None
    try:
        return datetime.fromtimestamp(float(ctx.now), tz=timezone.utc)
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def _is_credential_name(name: str) -> bool:
    lowered = name.lower()
    return any(word in lowered for word in _CREDENTIAL_WORDS)


def _mask_url(url: str) -> str:
    """``url`` with userinfo and credential-like query values masked.

    A URL that carries neither is returned exactly as written.
    """
    try:
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)[:200]
    except ValueError:
        return "[unparseable URL withheld]"
    has_userinfo = "@" in parts.netloc
    if not has_userinfo and not any(v and _is_credential_name(n) for n, v in pairs):
        return url
    netloc = "redacted@" + parts.netloc.rsplit("@", 1)[1] if has_userinfo else parts.netloc
    query = "&".join(
        quote(n, safe="") + "=" + quote(redact(v) if v and _is_credential_name(n) else v, safe="")
        for n, v in pairs)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


# --------------------------------------------------------------------------- js_endpoints

def _js_endpoints_extract(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_endpoints"], "max_endpoints", 1, js_endpoints.MAX_ENDPOINTS)
    found = js_endpoints.extract_endpoints(p["text"], base_url=p["url"] or "", max_endpoints=limit)
    dropped = 0
    if p["in_scope_only"]:
        if ctx.scope is None:
            raise ToolkitError("in_scope_only needs an active scope")
        kept = js_endpoints.filter_in_scope(found, ctx.scope)
        dropped, found = len(found) - len(kept), kept
    return {"count": len(found), "not_in_scope": dropped, "endpoints": _dicts(found, limit),
            "summary": js_endpoints.summarize_endpoints(found)}


# --------------------------------------------------------------------------- sourcemap

def _sourcemap_reference(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    ref = sourcemap.find_sourcemap_reference(p["text"], script_url=p["url"] or "",
                                             headers=_pairs(p["headers"]))
    if ref is None:
        return {"found": False, "reference": None}
    data = ref.to_dict()
    for key in ("url", "resolved_url"):
        data[key] = _mask_url(str(data.get(key) or ""))
    return {"found": True, "reference": data}


def _sourcemap_analyze(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    parsed = sourcemap.parse_sourcemap(p["text"])
    return _signals(sourcemap.analyze_sourcemap(parsed, source=p["source"] or ""))


# --------------------------------------------------------------------------- dom_sinks

def _dom_sinks_scan(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    limit = _int_in(p["max_signals"], "max_signals", 1, _MAX_SIGNALS)
    report = dom_sinks.scan_dom(p["text"], source=p["source"] or "")
    return _signals(dom_sinks.analyze_dom(report, max_signals=limit))


# --------------------------------------------------------------------------- html_forms

def _html_forms_extract(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    return html_forms.extract_page(p["text"], base_url=p["url"] or "").to_dict()


def _html_forms_analyze(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    surface = html_forms.extract_page(p["text"], base_url=p["url"] or "")
    return _signals(html_forms.analyze_page(surface, url=p["url"] or ""))


# --------------------------------------------------------------------------- graphql_intel

def _graphql_intel_operations(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    found = graphql_intel.extract_operations(p["text"])
    return {"count": len(found), "operations": _dicts(found)}


def _graphql_intel_schema(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    schema = graphql_intel.parse_introspection(p["introspection"])
    return _signals(graphql_intel.analyze_schema(schema))


# --------------------------------------------------------------------------- api_schema

def _merged_schema(samples: Any) -> Any:
    samples = _sequence(samples, "samples", _MAX_SAMPLES)
    if not samples:
        raise ToolkitError("parameter 'samples' needs at least one decoded JSON sample")
    return reduce(api_schema.merge_schemas, (api_schema.infer_schema(s) for s in samples))


def _api_schema_infer(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    node = _merged_schema(p["samples"])
    return {"samples": len(p["samples"]),
            "endpoint": api_schema.endpoint_family(p["endpoint"] or "") if p["endpoint"] else "",
            "paths": [list(row) for row in api_schema.flatten(node)],
            "schema": node.to_dict(), "json_schema": node.to_json_schema()}


def _api_schema_signals(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    node = _merged_schema(p["samples"])
    return _signals(api_schema.analyze_schema(node, endpoint=p["endpoint"] or ""))


# --------------------------------------------------------------------------- json_diff

def _diff_options(p: Dict[str, Any]) -> Any:
    return json_diff.DiffOptions(ignore_paths=tuple(p["ignore_paths"] or ()),
                                 ignore_volatile=bool(p.get("ignore_volatile", True)),
                                 array_mode=p.get("array_mode") or "index")


def _json_diff_compare(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    diff = json_diff.diff_json_text(p["old"], p["new"], options=_diff_options(p))
    out = diff.to_dict()
    out["summary"] = json_diff.summarize(diff)
    return out


def _json_diff_classify_access(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    verdict = json_diff.classify_access_text(p["owner"], p["other"], options=_diff_options(p))
    return verdict.to_dict()


# --------------------------------------------------------------------------- param_miner

def _param_miner_rank(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    top = _int_in(p["top"], "top", 1, _MAX_ROWS)
    ranked = param_miner.rank_params(param_miner.collect_params(_sequence(p["items"], "items")))
    return {"count": len(ranked), "params": _dicts(ranked, top)}


# --------------------------------------------------------------------------- endpoint_graph

def _endpoint_map(p: Dict[str, Any], ctx: OpContext) -> Any:
    return endpoint_graph.EndpointMap.from_observations(
        _sequence(p["observations"], "observations"), scope=ctx.scope, base=p["url"] or None)


def _endpoint_graph_map(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    graph = _endpoint_map(p, ctx)
    out = graph.to_dict()
    out["interesting_routes"] = _dicts(graph.interesting_routes())
    out["id_routes"] = _dicts(graph.id_bearing_routes())
    return out


def _endpoint_graph_signals(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    top = _int_in(p["top"], "top", 1, _MAX_SIGNALS)
    return _signals(_endpoint_map(p, ctx).to_signals(top=top))


# --------------------------------------------------------------------------- surface_diff

def _snapshot(value: Any, name: str) -> Any:
    if isinstance(value, list):
        return surface_diff.build_snapshot(_sequence(value, name), label=name)
    if isinstance(value, dict):
        return surface_diff.Snapshot.from_dict(value)
    raise ToolkitError(f"parameter {name!r} must be an array of rows or a snapshot object")


def _surface_diff(p: Dict[str, Any]) -> Any:
    return surface_diff.diff_snapshots(_snapshot(p["old"], "old"), _snapshot(p["new"], "new"))


def _surface_diff_compare(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    top = _int_in(p["top"], "top", 1, _MAX_ROWS)
    diff = _surface_diff(p)
    return {"changes": _dicts(surface_diff.rank_changes(diff, limit=top), top),
            "diff": diff.to_dict()}


def _surface_diff_markdown(p: Dict[str, Any], ctx: OpContext) -> str:
    limit = _int_in(p["max_items"], "max_items", 1, 200)
    return surface_diff.render_markdown(_surface_diff(p), max_items=limit)


# --------------------------------------------------------------------------- tech_fingerprint

def _tech_fingerprint_detect(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    headers = _pairs(p["headers"])
    if not headers and not p["body"] and not p["url"]:
        raise ToolkitError("supply at least one of: headers, body, url")
    found = tech_fingerprint.fingerprint(headers, p["body"] or "", url=p["url"] or "")
    if p["include_implied"]:
        found = tech_fingerprint.implied(found)
    return {"count": len(found), "technologies": _dicts(found)}


# --------------------------------------------------------------------------- waf_detect

def _waf_detect_classify(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    status = _int_in(p["status"], "status", 100, 599)
    headers, body = _pairs(p["headers"]), p["body"] or ""
    verdict = waf_detect.classify_block(status, headers, body, now=_now_datetime(ctx))
    out = {"layers": _dicts(waf_detect.detect_waf(status, headers, body)),
           "verdict": verdict.to_dict()}
    if p["current_rps"] is not None:
        if not (math.isfinite(p["current_rps"]) and 0 <= p["current_rps"] <= 1000):
            raise ToolkitError("parameter 'current_rps' must be between 0 and 1000")
        # Advice only: the wrapped function never recommends a rate above the current one.
        out["pacing"] = waf_detect.suggest_pacing(verdict, current_rps=p["current_rps"])
    return out


# --------------------------------------------------------------------------- takeover

def _takeover_match(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    status = p["status"]
    if status is not None:
        _int_in(status, "status", 100, 599)
    found = takeover.match_takeover(
        p["hostname"], cnames=tuple(p["cnames"] or ())[:50], status=status,
        headers=_pairs(p["headers"]), body=p["body"] or "", nxdomain=p["nxdomain"])
    return _signals(takeover.to_signals(found))


# --------------------------------------------------------------------------- cloud_assets

def _cloud_assets_find(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    found = cloud_assets.find_cloud_assets(p["text"], source=p["source"] or "")
    out = {"count": len(found), "assets": _dicts(found),
           "summary": cloud_assets.summarize_assets(found)}
    names = tuple(p["known_names"] or ())[:50]
    if ctx.scope is not None or names:
        out["first_party"] = cloud_assets.filter_first_party(
            found[:_MAX_ROWS], scope=ctx.scope, known_names=names).to_dict()
    return out


def _cloud_assets_classify_response(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    status = _int_in(p["status"], "status", 100, 599)
    return cloud_assets.classify_storage_response(
        p["url"], status, _pairs(p["headers"]), p["body"] or "").to_dict()


# --------------------------------------------------------------------------- dns_mail

def _dns_mail_analyze(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    return _signals(dns_mail.analyze_domain_records(p["domain"], p["text"]))


def _dns_mail_posture(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    signals = dns_mail.analyze_domain_records(p["domain"], p["text"])
    return dns_mail.mail_spoofing_posture(signals)


# --------------------------------------------------------------------------- robots_sitemap

def _discovery(files: Dict[str, str], p: Dict[str, Any], ctx: OpContext) -> Any:
    extra = {} if ctx.now is None else {"now": ctx.now}
    return robots_sitemap.analyze_discovery(files, base_url=p["url"], scope=ctx.scope, **extra)


def _robots_sitemap_robots(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    report = _discovery({"/robots.txt": p["text"]}, p, ctx)
    return {"robots": robots_sitemap.parse_robots(p["text"]).to_dict(),
            "leads": _dicts(report.leads), "out_of_scope": _dicts(report.out_of_scope),
            "note": robots_sitemap.HONOUR_NOTE}


def _robots_sitemap_discovery(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    files = p["files"]
    if not isinstance(files, dict) or not files:
        raise ToolkitError("parameter 'files' must be an object of {file name: content}")
    if len(files) > _MAX_FILES:
        raise ToolkitError(f"parameter 'files' has too many entries (limit {_MAX_FILES})", "too_large")
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in files.items()):
        raise ToolkitError("parameter 'files' must map file names to text content")
    return _discovery(files, p, ctx).to_dict()


# --------------------------------------------------------------------------- mobile_manifest

def _mobile(call: Any, *args: Any, **kwargs: Any) -> Any:
    # MobileConfigError is not a ValueError; re-raise so the caller sees its message.
    try:
        return call(*args, **kwargs)
    except mobile_manifest.MobileConfigError as exc:
        raise ToolkitError(str(exc)) from None


def _mobile_manifest_android(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    for name in ("min_sdk", "target_sdk"):
        if p[name] is not None:
            _int_in(p[name], name, 1, 100)
    manifest = _mobile(mobile_manifest.parse_android_manifest, p["text"],
                       min_sdk=p["min_sdk"], target_sdk=p["target_sdk"])
    return _signals(_mobile(mobile_manifest.analyze_android_manifest, manifest))


def _mobile_manifest_plist(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    plist = _mobile(mobile_manifest.parse_plist, p["text"])
    if p["kind"] == "entitlements":
        if p["entitlements"]:
            raise ToolkitError("parameter 'entitlements' is only used with kind 'info'")
        return _signals(_mobile(mobile_manifest.analyze_entitlements, plist))
    extra = _mobile(mobile_manifest.parse_plist, p["entitlements"]) if p["entitlements"] else None
    signals = list(_mobile(mobile_manifest.analyze_info_plist, plist, extra))
    if extra is not None:
        signals += list(_mobile(mobile_manifest.analyze_entitlements, extra))
    return _signals(signals)


# --------------------------------------------------------------------------- solidity_lint

def _solidity_lint_review(p: Dict[str, Any], ctx: OpContext) -> List[Dict[str, Any]]:
    return _signals(solidity_lint.lint_solidity(p["text"], filename=p["filename"] or ""))


def _solidity_lint_surface(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    parsed = solidity_lint.parse_solidity(p["text"], filename=p["filename"] or "")
    return {"contracts": solidity_lint.summarize_contracts(parsed),
            "pragmas": _dicts(parsed.pragmas, 50), "imports": _dicts(parsed.imports, 200),
            "notes": [str(n) for n in list(parsed.notes)[:50]]}


# --------------------------------------------------------------------------- wordlist_builder

_WORDLISTS = ("path", "param", "subdomain", "extension", "api_resource")


def _wordlist_builder_build(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(p["max_words"], "max_words", 1, 5000)
    sources = []
    for item in _sequence(p["sources"], "sources", 2_000):
        if not isinstance(item, dict) or item.get("kind") not in wordlist_builder.SOURCE_KINDS:
            raise ToolkitError("each source must be an object with kind one of: "
                               + ", ".join(wordlist_builder.SOURCE_KINDS))
        text, url = item.get("text", ""), item.get("url", "")
        if not isinstance(text, str) or not isinstance(url, str):
            raise ToolkitError("source text and url must be strings")
        sources.append(wordlist_builder.WordSource(item["kind"], text, url[:_URL_CAP]))
    bank = wordlist_builder.collect_words(sources)
    which = p["wordlist"]
    if which == "path":
        words = wordlist_builder.path_wordlist(bank, max_words=limit)
    elif which == "param":
        words = wordlist_builder.param_wordlist(bank, max_words=limit)
    elif which == "subdomain":
        words = wordlist_builder.subdomain_wordlist(bank, max_words=limit)
    elif which == "extension":
        words = wordlist_builder.extension_list(bank)
    else:
        words = wordlist_builder.api_resource_wordlist(bank)
    words = [str(w) for w in list(words)[:limit]]
    return {"wordlist": which, "count": len(words), "words": words,
            "stats": wordlist_builder.stats(bank)}


# --------------------------------------------------------------------------- dedupe

def _dedupe_cluster_signals(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    fields = tuple(p["by"] or ("analyzer", "kind"))
    clusters = dedupe.cluster_signals(_sequence(p["signals"], "signals"), by=fields,
                                      host_scope=bool(p["host_scope"]))
    return {"summary": dedupe.summarise_clusters(clusters), "clusters": _dicts(clusters)}


def _dedupe_find_duplicates(p: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    if not isinstance(p["finding"], dict):
        raise ToolkitError("parameter 'finding' must be a JSON object")
    existing = _sequence(p["existing"], "existing", dedupe.MAX_EXISTING_FINDINGS)
    threshold = p["threshold"]
    hits = dedupe.find_duplicates(p["finding"], existing, threshold=threshold)
    return {"count": len(hits), "threshold": threshold,
            "duplicates": [{"index": i, "score": score, "reasons": list(reasons)}
                           for i, score, reasons in hits[:_MAX_ROWS]]}


# --------------------------------------------------------------------------- catalogue

def _text(name: str = "text", description: str = "", required: bool = True) -> Param:
    return Param(name, "text", required=required, description=description, max_chars=_TEXT_CAP)


def _url(description: str, required: bool = False, name: str = "url") -> Param:
    return Param(name, "string", required=required, description=description, max_chars=_URL_CAP)


def _label(name: str, description: str) -> Param:
    return Param(name, "string", description=description, max_chars=_LABEL_CAP)


_HEADERS = Param("headers", "headers", description="Captured response headers.")
_BODY = _text("body", "Captured response body.", required=False)
_OBSERVATIONS = Param("observations", "json", required=True,
                      description="Array of URLs or {method, url, status, auth} objects already observed.")
_SAMPLES = Param("samples", "json", required=True,
                 description="Array of decoded JSON response bodies of one endpoint.")
_IGNORE_PATHS = Param("ignore_paths", "list",
                      description="JSON Pointer or dotted patterns to leave out of the comparison.")

_VAULT_SOL = (
    "pragma solidity ^0.8.20;\n"
    "contract Vault {\n"
    "    address public owner;\n"
    "    mapping(address => uint256) public balances;\n"
    "    function deposit() external payable { balances[msg.sender] += msg.value; }\n"
    "    function withdraw(uint256 amount) external {\n"
    "        (bool ok, ) = msg.sender.call{value: amount}(\"\");\n"
    "        require(ok);\n"
    "        balances[msg.sender] -= amount;\n"
    "    }\n"
    "    function setOwner(address next) external { owner = next; }\n"
    "}\n"
)
_ROBOTS_TXT = ("User-agent: *\nDisallow: /admin/\nDisallow: /api/internal/*\n"
               "Sitemap: https://www.example.com/sitemap.xml\n")
_DNS_TEXT = ('example.com. 300 IN TXT "v=spf1 include:_spf.example.net ~all"\n'
             '_dmarc.example.com. 300 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.com"\n'
             "example.com. 300 IN MX 10 mail.example.com.\n")
_MANIFEST_XML = (
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">'
    '<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33"/>'
    '<application android:allowBackup="true">'
    '<activity android:name=".LinkActivity" android:exported="true"><intent-filter>'
    '<action android:name="android.intent.action.VIEW"/>'
    '<category android:name="android.intent.category.BROWSABLE"/>'
    '<data android:scheme="exampleapp" android:host="open"/>'
    "</intent-filter></activity></application></manifest>"
)
_PLIST_XML = (
    '<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.app</string>'
    "<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>"
    "<key>CFBundleURLTypes</key><array><dict><key>CFBundleURLSchemes</key>"
    "<array><string>exampleapp</string></array></dict></array></dict></plist>"
)
_INTROSPECTION = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "types": [
        {"kind": "OBJECT", "name": "Query", "fields": [
            {"name": "user", "type": {"kind": "OBJECT", "name": "User"},
             "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}]}]},
        {"kind": "OBJECT", "name": "User", "fields": [
            {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID"}},
            {"name": "passwordHash", "args": [], "type": {"kind": "SCALAR", "name": "String"}}]},
    ]}}}
_HSTS_SIGNAL = {"analyzer": "security_headers", "kind": "headers.missing-hsts",
                "title": "Strict-Transport-Security header is missing", "severity": "low",
                "confidence": 0.8, "evidence": ""}


def operations() -> List[Operation]:
    """The reconnaissance-analyzer operations, in catalogue order."""
    return [
        Operation(
            id="analyzers.js_endpoints_extract", title="JavaScript endpoints",
            summary="Lists the URLs and API paths referenced by captured JavaScript text, "
                    "offline and without executing it.",
            run=_js_endpoints_extract, returns="json", tags=("javascript", "endpoints", "recon"),
            params=(_text(description="JavaScript source or bundle text."),
                    _url("URL of the page that loads the script; relative paths resolve against it."),
                    Param("max_endpoints", "integer", default=500,
                          description="Most endpoints to return (1 to 5000)."),
                    Param("in_scope_only", "boolean", default=False,
                          description="Keep only endpoints the active scope allows.")),
            example={"text": 'fetch("/api/v2/users/" + id + "/orders", {method: "POST"});\n'
                             'axios.get("https://api.example.com/v1/items?limit=10");',
                     "url": "https://app.example.com/dashboard"}),
        Operation(
            id="analyzers.sourcemap_reference", title="Source map reference",
            summary="Finds the source map reference of a captured script (comment or response "
                    "header), offline; the map is never fetched and URL credentials are masked.",
            run=_sourcemap_reference, returns="json", tags=("javascript", "sourcemap", "recon"),
            params=(_text(description="Captured script body."),
                    _url("URL the script was loaded from, to resolve a relative reference."),
                    _HEADERS),
            example={"text": "var a=1;\n//# sourceMappingURL=app.js.map\n",
                     "url": "https://app.example.com/static/app.js"}),
        Operation(
            id="analyzers.sourcemap_analyze", title="Source map review",
            summary="Parses captured source map JSON offline and reports which listed sources "
                    "deserve a human look first.",
            run=_sourcemap_analyze, returns="signals", tags=("javascript", "sourcemap", "review"),
            params=(Param("text", "text", required=True, max_chars=4_000_000,
                          description="Source map JSON text (revision 3)."),
                    _label("source", "Label for where the map came from.")),
            example={"text": '{"version":3,"file":"app.js","sources":["webpack:///./src/admin/Panel.tsx",'
                             '"webpack:///./src/config/settings.js"],"sourcesContent":["a","b"],'
                             '"names":[],"mappings":"AAAA"}',
                     "source": "app.js.map"}),
        Operation(
            id="analyzers.dom_sinks_scan", title="DOM sink review",
            summary="Reads captured JavaScript offline and lists DOM sinks, sources and heuristic "
                    "source-to-sink links as review candidates.",
            run=_dom_sinks_scan, returns="signals", tags=("javascript", "dom", "review"),
            params=(_text(description="JavaScript source or bundle text."),
                    _label("source", "Label (URL or file name) copied to the signals."),
                    Param("max_signals", "integer", default=200,
                          description="Most signals to return (1 to 500).")),
            example={"text": 'var q = location.hash.slice(1);\n'
                             'document.getElementById("out").innerHTML = q;',
                     "source": "app.js"}),
        Operation(
            id="analyzers.html_forms_extract", title="HTML surface",
            summary="Extracts forms, fields, links, resources, meta tags and comments from one "
                    "captured HTML document, offline; field values are redacted.",
            run=_html_forms_extract, returns="json", tags=("html", "forms", "recon"),
            params=(_text(description="Captured HTML document."),
                    _url("URL the document was fetched from.")),
            example={"text": '<form action="/login" method="post"><input name="user">'
                             '<input type="password" name="pass"></form><a href="/admin">Admin</a>',
                     "url": "https://app.example.com/login"}),
        Operation(
            id="analyzers.html_forms_analyze", title="HTML form review",
            summary="Reviews the forms and resources of one captured HTML document offline and "
                    "returns review candidates.",
            run=_html_forms_analyze, returns="signals", tags=("html", "forms", "review"),
            params=(_text(description="Captured HTML document."),
                    _url("URL the document was fetched from; origin checks need it.")),
            example={"text": '<form action="/login" method="post"><input name="user">'
                             '<input type="password" name="pass"></form>',
                     "url": "http://app.example.com/login"}),
        Operation(
            id="analyzers.graphql_intel_operations", title="GraphQL operations",
            summary="Finds and parses GraphQL operations embedded in captured JavaScript or other "
                    "text, offline.",
            run=_graphql_intel_operations, returns="json", tags=("graphql", "javascript", "recon"),
            params=(_text(description="JavaScript or other text that embeds GraphQL documents."),),
            example={"text": "const Q = gql`query GetUser($id: ID!) { user(id: $id) { id email } }`;"}),
        Operation(
            id="analyzers.graphql_intel_schema", title="GraphQL schema review",
            summary="Reviews a captured GraphQL introspection result offline and says where to "
                    "look first.",
            run=_graphql_intel_schema, returns="signals", tags=("graphql", "schema", "review"),
            params=(Param("introspection", "json", required=True,
                          description="Introspection result: {\"data\": {\"__schema\": ...}}."),),
            example={"introspection": _INTROSPECTION}),
        Operation(
            id="analyzers.api_schema_infer", title="API schema inference",
            summary="Infers a merged schema (types, formats, required keys) from decoded JSON "
                    "response samples, offline; sensitive values are not kept.",
            run=_api_schema_infer, returns="json", tags=("api", "schema", "json"),
            params=(_SAMPLES, _label("endpoint", "Method and URL or path the samples belong to.")),
            example={"samples": [{"id": 17, "email": "a@example.com", "role": "user"},
                                 {"id": 18, "email": "b@example.com"}],
                     "endpoint": "GET https://api.example.com/users/17"}),
        Operation(
            id="analyzers.api_schema_signals", title="API schema review",
            summary="Reviews the schema inferred from decoded JSON response samples offline and "
                    "returns field-level review candidates.",
            run=_api_schema_signals, returns="signals", tags=("api", "schema", "review"),
            params=(_SAMPLES, _label("endpoint", "Label for the endpoint the samples belong to.")),
            example={"samples": [{"id": 17, "email": "a@example.com",
                                  "orders": [{"user_id": 4, "sku": "x"}]}],
                     "endpoint": "GET /users/{id}"}),
        Operation(
            id="analyzers.json_diff_compare", title="JSON diff",
            summary="Compares two captured JSON bodies path by path, offline, ignoring volatile "
                    "noise by default.",
            run=_json_diff_compare, returns="json", tags=("json", "diff", "compare"),
            params=(_text("old", "First (older) JSON body."), _text("new", "Second (newer) JSON body."),
                    Param("array_mode", "enum", choices=tuple(json_diff.ARRAY_MODES), default="index",
                          description="How arrays are aligned."),
                    Param("ignore_volatile", "boolean", default=True,
                          description="Ignore timestamps, request ids and similar noise."),
                    _IGNORE_PATHS),
            example={"old": '{"id": 1, "name": "alice", "role": "admin"}',
                     "new": '{"id": 2, "name": "bob"}'}),
        Operation(
            id="analyzers.json_diff_classify_access", title="Access diff label",
            summary="Labels how the JSON bodies two identities received differ structurally, "
                    "offline; a measurement for a reviewer, never an authorisation verdict.",
            run=_json_diff_classify_access, returns="json", tags=("json", "diff", "access"),
            params=(_text("owner", "Body the resource owner received."),
                    _text("other", "Body another identity received for the same request."),
                    _IGNORE_PATHS),
            example={"owner": '{"id": 7, "email": "a@example.com", "plan": "pro"}',
                     "other": '{"id": 8, "email": "b@example.com", "plan": "free"}'}),
        Operation(
            id="analyzers.param_miner_rank", title="Parameter ranking",
            summary="Collects the parameters seen in already-captured URLs and requests and ranks "
                    "them for manual review, offline; secret-shaped values are redacted.",
            run=_param_miner_rank, returns="json", tags=("parameters", "ranking", "recon"),
            params=(Param("items", "json", required=True,
                          description="Array of URLs or {method, url, body, content_type} objects."),
                    Param("top", "integer", default=50,
                          description="Most parameters to return (1 to 500).")),
            example={"items": ["https://app.example.com/users/42?redirect_url=https%3A%2F%2Fexample.com",
                               {"method": "POST", "url": "https://app.example.com/api/orders/17",
                                "body": '{"user_id": 5, "file": "a.pdf"}',
                                "content_type": "application/json"}]}),
        Operation(
            id="analyzers.endpoint_graph_map", title="Endpoint map",
            summary="Builds templated routes per host from already-observed URLs, offline; the "
                    "active scope only drops out-of-scope observations.",
            run=_endpoint_graph_map, returns="json", tags=("endpoints", "routes", "recon"),
            params=(_OBSERVATIONS, _url("Base URL used to resolve relative observations.")),
            example={"observations": ["https://api.example.com/api/v1/users/1",
                                      "https://api.example.com/api/v1/users/2",
                                      {"method": "POST", "url": "https://api.example.com/api/v1/users",
                                       "status": 201},
                                      "https://api.example.com/admin/export?format=csv"]}),
        Operation(
            id="analyzers.endpoint_graph_signals", title="Endpoint map review",
            summary="Turns a route map built offline from already-observed URLs into review "
                    "candidates (identifier routes, admin-looking routes, version gaps).",
            run=_endpoint_graph_signals, returns="signals", tags=("endpoints", "routes", "review"),
            params=(_OBSERVATIONS, _url("Base URL used to resolve relative observations."),
                    Param("top", "integer", default=100,
                          description="Most signals to return (1 to 500).")),
            example={"observations": ["https://api.example.com/api/v1/users/1",
                                      "https://api.example.com/api/v1/users/2",
                                      "https://api.example.com/admin/export"]}),
        Operation(
            id="analyzers.surface_diff_compare", title="Surface diff",
            summary="Compares two captures of the attack surface offline and ranks what changed; "
                    "a measurement of two captures, not a statement about the target.",
            run=_surface_diff_compare, returns="json", tags=("surface", "diff", "recon"),
            params=(Param("old", "json", required=True,
                          description="Earlier capture: array of host/URL rows, or a snapshot object."),
                    Param("new", "json", required=True,
                          description="Later capture: array of host/URL rows, or a snapshot object."),
                    Param("top", "integer", default=100,
                          description="Most ranked changes to return (1 to 500).")),
            example={"old": [{"url": "https://app.example.com/admin", "status": 403}],
                     "new": [{"url": "https://app.example.com/admin", "status": 200},
                             {"host": "dev.example.com"}]}),
        Operation(
            id="analyzers.surface_diff_markdown", title="Surface diff digest",
            summary="Renders the difference between two attack-surface captures as a Markdown "
                    "digest, offline.",
            run=_surface_diff_markdown, returns="text", tags=("surface", "diff", "markdown"),
            params=(Param("old", "json", required=True,
                          description="Earlier capture: array of host/URL rows, or a snapshot object."),
                    Param("new", "json", required=True,
                          description="Later capture: array of host/URL rows, or a snapshot object."),
                    Param("max_items", "integer", default=50,
                          description="Most items per section (1 to 200).")),
            example={"old": [{"url": "https://app.example.com/", "status": 200}],
                     "new": [{"url": "https://app.example.com/", "status": 200},
                             {"url": "https://app.example.com/api/v2/export", "status": 200}]}),
        Operation(
            id="analyzers.tech_fingerprint_detect", title="Technology fingerprint",
            summary="Names the software that most likely produced one captured response, offline, "
                    "from its headers, cookie names, body and URL; an inventory hint, not proof.",
            run=_tech_fingerprint_detect, returns="json", tags=("technology", "fingerprint", "recon"),
            params=(_HEADERS, _BODY, _url("Request URL of the captured response."),
                    Param("include_implied", "boolean", default=True,
                          description="Add technologies implied by the observed ones.")),
            example={"headers": {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.1"},
                     "body": '<meta name="generator" content="WordPress 6.4.2">',
                     "url": "https://app.example.com/"}),
        Operation(
            id="analyzers.waf_detect_classify", title="WAF and block classification",
            summary="Names the protection layers seen in one captured response and tells a block, "
                    "challenge or rate limit apart from the application, offline; pacing advice "
                    "only ever lowers the rate.",
            run=_waf_detect_classify, returns="json", tags=("waf", "cdn", "pacing"),
            params=(Param("status", "integer", required=True, description="Response status code."),
                    _HEADERS, _BODY,
                    Param("current_rps", "number",
                          description="Current request rate; adds a pacing recommendation.")),
            example={"status": 403,
                     "headers": {"Server": "cloudflare", "CF-RAY": "8a1b2c3d4e5f6a7b-FRA"},
                     "body": "<title>Attention Required! | Cloudflare</title>"
                             "Sorry, you have been blocked",
                     "current_rps": 4}),
        Operation(
            id="analyzers.takeover_match", title="Takeover indicators",
            summary="Matches a hostname's supplied CNAME chain and captured response against "
                    "documented dangling-DNS patterns, offline; nothing is resolved or claimed.",
            run=_takeover_match, returns="signals", tags=("dns", "takeover", "review"),
            params=(Param("hostname", "string", required=True, max_chars=253,
                          description="Hostname the data belongs to."),
                    Param("cnames", "list", description="CNAME chain already resolved by the caller."),
                    Param("status", "integer", description="Status of a response already captured."),
                    _HEADERS, _BODY,
                    Param("nxdomain", "boolean",
                          description="True when the caller saw that the final target does not resolve.")),
            example={"hostname": "shop.example.com", "cnames": ["example-shop.s3.amazonaws.com"],
                     "status": 404,
                     "body": "<Error><Code>NoSuchBucket</Code>"
                             "<Message>The specified bucket does not exist</Message></Error>"}),
        Operation(
            id="analyzers.cloud_assets_find", title="Cloud asset references",
            summary="Lists cloud storage, function and CDN references literally present in "
                    "captured text, offline; a name never proves ownership.",
            run=_cloud_assets_find, returns="json", tags=("cloud", "storage", "recon"),
            params=(_text(description="Captured JavaScript, HTML, JSON or configuration text."),
                    _label("source", "Label copied to every asset."),
                    Param("known_names", "list",
                          description="Brand or product names used to split related from unrelated names.")),
            example={"text": 'const cdn = "https://example-assets.s3.eu-west-1.amazonaws.com/img/logo.png";',
                     "source": "app.js", "known_names": ["example"]}),
        Operation(
            id="analyzers.cloud_assets_classify_response", title="Storage response label",
            summary="Describes what one captured response from a cloud storage URL shows "
                    "(listing, access denied, missing name, redirect), offline.",
            run=_cloud_assets_classify_response, returns="json", tags=("cloud", "storage", "review"),
            params=(_url("URL of the captured request.", required=True),
                    Param("status", "integer", required=True, description="Response status code."),
                    _HEADERS, _BODY),
            example={"url": "https://example-assets.s3.amazonaws.com/", "status": 200,
                     "headers": {"Content-Type": "application/xml"},
                     "body": "<ListBucketResult><Name>example-assets</Name>"
                             "<Contents><Key>img/logo.png</Key></Contents></ListBucketResult>"}),
        Operation(
            id="analyzers.dns_mail_analyze", title="Mail DNS review",
            summary="Reviews pasted DNS record text (SPF, DMARC, DKIM, CAA, MX) for one domain, "
                    "offline; nothing is resolved.",
            run=_dns_mail_analyze, returns="signals", tags=("dns", "mail", "review"),
            params=(Param("domain", "string", required=True, max_chars=253,
                          description="Domain the records belong to."),
                    _text(description="dig output, dig +short output or zone-file style lines.")),
            example={"domain": "example.com", "text": _DNS_TEXT}),
        Operation(
            id="analyzers.dns_mail_posture", title="Mail spoofing posture",
            summary="Condenses the SPF and DMARC records in pasted DNS text into a neutral posture "
                    "summary, offline; an inference from published records only.",
            run=_dns_mail_posture, returns="json", tags=("dns", "mail", "summary"),
            params=(Param("domain", "string", required=True, max_chars=253,
                          description="Domain the records belong to."),
                    _text(description="dig output, dig +short output or zone-file style lines.")),
            example={"domain": "example.com", "text": _DNS_TEXT}),
        Operation(
            id="analyzers.robots_sitemap_robots", title="robots.txt leads",
            summary="Parses already-fetched robots.txt content offline and lists disallowed paths "
                    "as leads for manual, in-scope review; they are not crawl targets.",
            run=_robots_sitemap_robots, returns="json", tags=("robots", "discovery", "recon"),
            params=(_text(description="robots.txt content."),
                    _url("Site the file was fetched from.", required=True)),
            example={"text": _ROBOTS_TXT, "url": "https://www.example.com/"}),
        Operation(
            id="analyzers.robots_sitemap_discovery", title="Discovery files",
            summary="Runs every discovery-file parser (robots.txt, sitemaps, security.txt, "
                    "well-known JSON) over already-fetched content, offline; file names are labels.",
            run=_robots_sitemap_discovery, returns="json", tags=("robots", "sitemap", "discovery"),
            params=(Param("files", "json", required=True,
                          description="Object of {file name or URL: content text}; names are never opened."),
                    _url("Site the files were fetched from.", required=True)),
            example={"files": {"/robots.txt": _ROBOTS_TXT,
                               "/.well-known/security.txt":
                                   "Contact: mailto:security@example.com\n"
                                   "Policy: https://www.example.com/security-policy\n"},
                     "url": "https://www.example.com/"}),
        Operation(
            id="analyzers.mobile_manifest_android", title="Android manifest review",
            summary="Reviews decoded AndroidManifest.xml text offline (exported components, deep "
                    "links, backup and cleartext flags) and returns review candidates.",
            run=_mobile_manifest_android, returns="signals", tags=("mobile", "android", "review"),
            params=(_text(description="Decoded AndroidManifest.xml text (apktool or jadx output)."),
                    Param("min_sdk", "integer", description="Fallback minSdkVersion (1 to 100)."),
                    Param("target_sdk", "integer", description="Fallback targetSdkVersion (1 to 100).")),
            example={"text": _MANIFEST_XML}),
        Operation(
            id="analyzers.mobile_manifest_plist", title="iOS plist review",
            summary="Reviews an iOS Info.plist or entitlements file in XML form offline and "
                    "returns review candidates.",
            run=_mobile_manifest_plist, returns="signals", tags=("mobile", "ios", "review"),
            params=(_text(description="Property list in XML form."),
                    Param("kind", "enum", choices=("info", "entitlements"), default="info",
                          description="What the property list is."),
                    _text("entitlements", "Entitlements plist to review with an Info.plist.",
                          required=False)),
            example={"text": _PLIST_XML}),
        Operation(
            id="analyzers.solidity_lint_review", title="Solidity review candidates",
            summary="Reads Solidity source offline and points an auditor at lines worth reading; "
                    "nothing is compiled or sent to a chain.",
            run=_solidity_lint_review, returns="signals", tags=("solidity", "web3", "review"),
            params=(_text(description="Solidity source text."),
                    _label("filename", "Label used in locations; never opened.")),
            example={"text": _VAULT_SOL, "filename": "Vault.sol"}),
        Operation(
            id="analyzers.solidity_lint_surface", title="Solidity external surface",
            summary="Lists the public and external functions of each contract in Solidity source, "
                    "offline: the table a manual audit starts from.",
            run=_solidity_lint_surface, returns="json", tags=("solidity", "web3", "surface"),
            params=(_text(description="Solidity source text."),
                    _label("filename", "Label used in the result; never opened.")),
            example={"text": _VAULT_SOL, "filename": "Vault.sol"}),
        Operation(
            id="analyzers.wordlist_builder_build", title="Target word list",
            summary="Builds a small target-shaped word list from already-captured content, "
                    "offline; it sends nothing and emits no credentials or user names.",
            run=_wordlist_builder_build, returns="json", tags=("wordlist", "discovery", "recon"),
            params=(Param("sources", "json", required=True,
                          description="Array of {kind, text, url}; kind is url, html, js, json, "
                                      "api_spec, headers, graphql or text."),
                    Param("wordlist", "enum", choices=_WORDLISTS, default="path",
                          description="Which list to build."),
                    Param("max_words", "integer", default=500,
                          description="Most words to return (1 to 5000).")),
            example={"sources": [{"kind": "url",
                                  "text": "https://app.example.com/api/v2/userProfiles/42/"
                                          "billing-history.json?sortOrder=asc"},
                                 {"kind": "js", "text": 'fetch("/api/v2/adminPanel/exportReport");',
                                  "url": "https://app.example.com/app.js"}],
                     "wordlist": "path", "max_words": 50}),
        Operation(
            id="analyzers.dedupe_cluster_signals", title="Signal clusters",
            summary="Folds repeated review signals into one cluster per root cause, offline.",
            run=_dedupe_cluster_signals, returns="json", tags=("dedupe", "signals", "triage"),
            params=(Param("signals", "json", required=True,
                          description="Array of signal objects (analyzer, kind, title, severity, location)."),
                    Param("by", "list", description="Fields to group by; default analyzer and kind."),
                    Param("host_scope", "boolean", default=True,
                          description="Give each host its own cluster.")),
            example={"signals": [dict(_HSTS_SIGNAL, location="https://app.example.com/products/1"),
                                 dict(_HSTS_SIGNAL, location="https://app.example.com/products/2"),
                                 dict(_HSTS_SIGNAL, location="https://api.example.com/v1/me")]}),
        Operation(
            id="analyzers.dedupe_find_duplicates", title="Duplicate findings",
            summary="Scores a new candidate finding against earlier ones offline, so a likely "
                    "duplicate is looked at before anything is reported.",
            run=_dedupe_find_duplicates, returns="json", tags=("dedupe", "findings", "triage"),
            params=(Param("finding", "json", required=True,
                          description="New candidate: {title, weakness, asset, endpoint, parameter}."),
                    Param("existing", "json", required=True,
                          description="Array of earlier findings with the same fields."),
                    Param("threshold", "number", default=dedupe.DEFAULT_THRESHOLD,
                          description="Lowest similarity to report (0 to 1).")),
            example={"finding": {"title": "Reflected XSS in search parameter q", "weakness": "XSS",
                                 "asset": "app.example.com",
                                 "endpoint": "https://app.example.com/search?q=1"},
                     "existing": [{"title": "Cross-site scripting (reflected) via q on /search",
                                   "weakness": "Cross-site Scripting", "asset": "app.example.com",
                                   "endpoint": "https://app.example.com/search?q=abc"},
                                  {"title": "Missing HSTS header", "asset": "app.example.com"}]}),
    ]
