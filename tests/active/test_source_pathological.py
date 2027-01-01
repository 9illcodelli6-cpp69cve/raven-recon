"""Files made to keep the source readers busy for hours. Each of these did."""
import time

import pytest

from raven.active.code.project import _scripts
from raven.active.session import coerce_params
from raven.active.tools import code, routes

EXPRESS = "app.get('/z', (req, res) => { require('child_process').exec(req.query.a) })\n"
VUE = "<script>\neval(location.hash)\n</script>\n"


def run(module, tmp_path, name, text):
    (tmp_path / name).write_text(text)
    started = time.monotonic()
    out = module.run(None, coerce_params(module, {"path": str(tmp_path)}))
    return out, time.monotonic() - started


@pytest.mark.parametrize("module, name, text", [
    (code, "a.vue", VUE + ("<script>" * 10 + "\n") * 12_000),
    (code, "a.vue", VUE + ("<script " * 10 + "\n") * 12_000),
    (code, "a.js", EXPRESS + ("const a=" * 11 + "\n") * 6_000),
    (routes, "a.js", EXPRESS + ("const a=" * 11 + "\n") * 6_000),
    (code, "a.js", EXPRESS + ('"a"+' * 22 + "\n") * 8_000),
    (routes, "a.rs", ('Router::new().route("/a",' * 3 + "\n") * 15_000),
    (routes, "b.rs", "use axum::Router;\n" + "".join(f"Router::new().route(\"/a{i}\", get(u{i}::l))\n" for i in range(30_000))),
], ids=["vue script", "vue open tag", "code names", "routes names", "long sum", "rust routers", "rust modules"])
def test_reading_time_grows_with_the_size_only(tmp_path, module, name, text):
    out, took = run(module, tmp_path, name, text)
    assert took < 12
    if not name.endswith(".rs"):
        assert module is routes or out.findings


def test_script_blocks_keep_their_lines():
    text = "<template>\n<p>a</p></template>\n<SCRIPT lang='ts'>\nlet a = 1\n</script >\n<style>x</style>\n<script setup>b()</script>\n<script>open"
    assert _scripts(text) == "\n\n\nlet a = 1\n\n\nb()"
    assert _scripts("no blocks") == "" and _scripts("<script") == "" and _scripts("<scripts>a</script>") == ""


def test_long_sums_keep_every_part(tmp_path):
    parts = "+".join(f'"p{i}"' for i in range(80))
    out, _ = run(code, tmp_path, "a.js", f"app.get('/z', (req, res) => {{ require('child_process').exec({parts} + req.query.a + {parts}) }})\n")
    assert [f.check_id for f in out.findings] == ["code.cmd"]
