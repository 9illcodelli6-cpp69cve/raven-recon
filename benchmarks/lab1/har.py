"""Writes the captured request of one endpoint as HAR."""
import json
from urllib.parse import urlencode
def entry(ep, base, **over):
    s = {**ep.spec, **over}; u = base + ep.path + s.get("suffix", "") + ("?" + urlencode(s["q"]) if s.get("q") else "")
    h = [{"name": k, "value": v} for k, v in (s.get("headers") or {}).items()]; post = None
    if s.get("cookies"): h.append({"name": "Cookie", "value": "; ".join("%s=%s" % kv for kv in s["cookies"].items())})
    for key, ct, enc in (("form", "application/x-www-form-urlencoded", urlencode), ("json", "application/json", json.dumps), ("text", "application/xml", str)):
        if s.get(key) is not None: post = {"mimeType": ct, "text": enc(s[key])}; h.append({"name": "Content-Type", "value": ct})
    r = {"method": s.get("method", "GET"), "url": u, "httpVersion": "HTTP/1.1", "headers": h, "queryString": [], "cookies": []}
    if post: r["postData"] = post
    return {"request": r, "response": {"status": 200, "headers": [], "content": {"text": "", "mimeType": "text/html"}}}
def har(ep, base): return {"log": {"version": "1.2", "creator": {"name": "lab", "version": "1"}, "entries": [entry(ep, base)] + [entry(ep, base, **x) for x in ep.spec.get("extra", [])]}}
