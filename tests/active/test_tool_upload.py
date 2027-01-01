import email
import json
import posixpath
import re
import uuid
from urllib.parse import unquote

import pytest

from raven.active.http import StopScan
from raven.active.session import coerce_params
from raven.active.tools import upload

from .lab import Lab

JSON = {"Content-Type": "application/json"}
TYPES = {"html": "text/html", "svg": "image/svg+xml", "png": "image/png", "gif": "image/gif", "txt": "text/plain", "php": "text/html"}


class Site:
    """An upload endpoint with a real (in-memory) document root."""

    def __init__(self, *, allow=None, types=None, rename=False, tell=True, basename=True, headers=None, magic=False, escape=False,
                 types_map=TYPES, flat=False, host=""):
        self.files, self.o = {}, dict(allow=allow, types=types, rename=rename, tell=tell, basename=basename, headers=headers or {},
                                      magic=magic, escape=escape, types_map=types_map, flat=flat, host=host)
        self.lab = Lab({"/app/upload": self.receive, "/*": self.serve})

    def receive(self, r):
        o = self.o
        msg = email.message_from_string(f"Content-Type: {r.headers['content-type']}\n\n" + r.body)
        part = next(p for p in msg.get_payload() if p.get_param("name", header="content-disposition") == "file")
        name = re.search(r'filename="([^"]*)"', part["Content-Disposition"])[1]
        content, ext = part.get_payload(), name.rpartition(".")[2]
        if o["allow"] and ext not in o["allow"] or o["types"] and part.get_content_type() not in o["types"]:
            return 200, JSON, json.dumps({"ok": False, "error": f"{name}: type not allowed"})
        if o["magic"] and not content.startswith("GIF89a") or len(name) > 255:
            return 400, JSON, '{"error":"not an image"}'
        if o["rename"]:
            name = f"{uuid.uuid4()}.{ext}"
        elif o["basename"]:
            name = posixpath.basename(name)
        self.files[posixpath.normpath("/uploads/" + name)] = content
        return 200, JSON, json.dumps({"ok": True, "url": f"{o['host']}/uploads/{name}"} if o["tell"] else {"ok": True})

    def serve(self, r):
        path, o = unquote(r.path), self.o
        if o["flat"]:
            path = "/uploads/" + posixpath.basename(path)
        if path not in self.files:
            return 404, {"Content-Type": "text/html"}, f"<h1>{path} not found</h1>"
        text = self.files[path]
        ctype = o["types_map"].get(path.rpartition(".")[2], "application/octet-stream")
        return 200, {"Content-Type": ctype, **o["headers"]}, text.replace("<", "&lt;") if o["escape"] else text


def request(site, filename="photo.gif", ctype="image/gif", content="GIF89a picture", host=None):
    lines = [f"POST {host or site.lab.base}/app/upload HTTP/1.1", "Host: 127.0.0.1", "Cookie: sid=abc123",
             "Content-Type: multipart/form-data; boundary=XX", "", "--XX", 'Content-Disposition: form-data; name="album"', "", "7", "--XX",
             f'Content-Disposition: form-data; name="file"; filename="{filename}"', f"Content-Type: {ctype}", "", content, "--XX--", ""]
    return "\n".join(lines)


def go(site, allow=("safe", "state_changing"), budget=5000, text=None, **params):
    with site.lab.session(allow=allow, budget=budget) as s:
        try:
            result = upload.run(s, coerce_params(upload, {"request": text or request(site), **params}))
        except StopScan as exc:
            result = s.stopped_result(exc)
    json.dumps(result.to_dict())
    return result


def found(result):
    return {f.check_id: f for f in result.findings}


def status(result):
    return {u["label"]: u["accepted"] for u in result.data["uploaded"]}


def test_open_upload_reports_active_content_and_script_extension():
    site = Site()
    result = go(site)
    f = found(result)
    assert set(f) == {"upload.active_content", "upload.dangerous_extension"}
    html, php = f["upload.active_content"], f["upload.dangerous_extension"]
    assert (html.severity, html.confidence, html.param) == ("medium", "confirmed", "file") and "HTML file" in html.detail["variants"]
    assert (php.severity, php.confidence) == ("medium", "firm") and "execution was not tested" in php.evidence
    uploads = [h for h in site.lab.hits if h.method == "POST"]
    assert len(uploads) <= 12 and len(site.lab.hits) <= 12 * 3 + 5 and 'name="album"\r\n\r\n7' in uploads[0].body
    assert {posixpath.basename(u["filename"]) for u in result.data["uploaded"]} >= {p.rpartition("/")[2] for p in site.files}
    assert any(ln.startswith("delete these files") for ln in result.lines) and any("no allow-list" in ln for ln in result.lines)
    assert "abc123" not in json.dumps(result.to_dict())


def test_nothing_sent_is_executable():
    site = Site(allow=("gif",))
    go(site, max_uploads=30)
    for h in site.lab.hits:
        assert not re.search(r"<\?php|<%|<script|\bon\w+=|javascript:|eval\(", h.body, re.I)


@pytest.mark.parametrize("options", [
    dict(allow=("gif",)),                                                                   # extension allow-list
    dict(headers={"Content-Disposition": "attachment"}, types_map={}),
    dict(headers={"Content-Security-Policy": "default-src 'none'; sandbox"}, allow=("gif", "html", "svg")),
    dict(escape=True, allow=("gif", "html", "svg"))])
def test_safe_uploads_have_no_active_content(options):
    result = go(Site(**options))
    assert "upload.active_content" not in found(result) and "upload.path_traversal" not in found(result)


def test_allow_list_gives_no_finding_and_is_described():
    result = go(Site(allow=("gif",)), max_uploads=30)
    s = status(result)
    assert result.findings == [] and s["control"] and s["../ in the name"] and not s["HTML file"] and not s["unknown extension"]
    assert s["double extension"] and s["300 character name"] is False and not result.data["not_tried"]
    assert any("content is not compared" in ln for ln in result.lines)


def test_only_the_content_type_is_checked():
    result = go(Site(types=("image/gif",)))
    s = status(result)
    assert not s["HTML file"] and s["HTML file, original content type"] and s[".php, original content type"]
    assert set(found(result)) == {"upload.active_content", "upload.dangerous_extension"}


def test_script_extension_served_as_a_download_is_tentative():
    f = found(go(Site(types_map={})))
    assert set(f) == {"upload.dangerous_extension"}
    assert (f["upload.dangerous_extension"].severity, f["upload.dangerous_extension"].confidence) == ("low", "tentative")


def test_renamed_files_are_followed_through_the_answer():
    site = Site(rename=True)
    f = found(go(site))
    assert "upload.active_content" in f and "upload.path_traversal" not in f
    assert re.search(r"/uploads/[0-9a-f-]{36}\.(html|svg)$", f["upload.active_content"].detail["stored_url"])


def test_path_traversal_and_its_safe_twins():
    f = found(go(Site(basename=False, allow=("gif",))))
    assert f["upload.path_traversal"].severity == "high" and f["upload.path_traversal"].confidence == "confirmed"
    assert re.search(r"\d/rvn[0-9a-f]{8}\.gif$", f["upload.path_traversal"].detail["stored_url"])
    assert found(go(Site(allow=("gif",)))) == {}
    assert found(go(Site(allow=("gif",), flat=True))) == {}         # serves any directory from one place


@pytest.mark.parametrize("retrieve", ["/uploads/{name}", "/uploads/{stem}.html"])
def test_retrieve_template(retrieve):
    silent = go(Site(tell=False))
    assert silent.findings == [] and any("--retrieve" in ln for ln in silent.lines)
    assert "upload.active_content" in found(go(Site(tell=False), retrieve=retrieve))


def test_retrieve_regex():
    assert "upload.active_content" in found(go(Site(), retrieve=r'"url": "([^"]+)"'))
    with pytest.raises(ValueError, match="regular expression"):
        go(Site(), retrieve="(")


def test_out_of_scope_storage_is_not_fetched():
    site = Site(host="https://cdn.invalid")
    result = go(site)
    assert result.findings == [] and all(h.method == "POST" for h in site.lab.hits)
    assert any("outside the scope (cdn.invalid)" in ln for ln in result.lines)


def test_binary_picture_becomes_a_gif_and_magic_bytes_are_seen():
    site = Site(magic=True)
    result = go(site, text=request(site, "a.png", "image/png", "\ufffdPNG\r\n\x1a\ufffd"))
    s = status(result)
    assert s["control"] and s["HTML file"] is False and s["unknown extension"] is False
    assert site.lab.hits[0].body.count("GIF89a") == 1 and "\ufffd" not in site.lab.hits[0].body
    assert upload.GIF.isascii()


def test_broken_control_stops_everything():
    site = Site()
    site.lab.routes["/app/upload"] = lambda r: (403, JSON, '{"error":"csrf"}')
    result = go(site, text=request(site, "a.txt", "text/plain", "hello"))
    assert len(site.lab.hits) == 1 and not result.findings and "control upload was not accepted (status 403)" in result.lines[0]


def test_consent_scope_and_bad_input():
    site = Site()
    refused = go(site, allow=("safe", "intrusive"))
    assert refused.data["ran"] is False and not site.lab.hits
    site = Site()
    outside = go(site, text=request(site, host="https://evil.invalid"))
    assert outside.data["ran"] is False and not site.lab.hits
    with pytest.raises(ValueError, match="curl -F"):
        go(Site(), text="curl https://127.0.0.1/up -F 'file=@a.png'")


def test_stopped_run_still_lists_the_files():
    site = Site()
    result = go(site, budget=5)
    sent = [h for h in site.lab.hits if h.method == "POST"]
    assert "partial results kept" in result.lines[-1] and len(result.data["uploaded"]) >= len(sent) > 1
    assert any(ln.startswith("delete these files") for ln in result.lines)
