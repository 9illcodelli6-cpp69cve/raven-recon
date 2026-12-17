"""H08 — untrusted text shown by the two web UIs stays text.

The escape helpers are taken verbatim from web/prototype.html and web/index.html
and run under Node (if installed) on synthetic strings. Static checks pin the
sinks that were fixed so they keep going through the helpers. This is a unit
check of the helpers and sinks, not a real-browser test.
"""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTO = (ROOT / "web" / "prototype.html").read_text(encoding="utf-8")
INDEX = (ROOT / "web" / "index.html").read_text(encoding="utf-8")

SAMPLES = [
    '<img src=x onerror="alert(1)">',
    "a < b && c > d",
    "\"double\" and 'single' quotes",
    "</td><script>bad()</script>",
    "مرحبا <b>عريض</b> «اقتباس» & نص",
    "{{template}} ${expr} `tick`",
]


def _extract(src, name):
    m = re.search(r"function " + re.escape(name) + r"\([^)]*\)\{.*?\}\s*(?=\n|function )", src)
    if not m:
        raise AssertionError(f"{name} not found")
    return m.group(0)


NODE = shutil.which("node") or (
    "/opt/node22/bin/node" if Path("/opt/node22/bin/node").exists() else None)


@unittest.skipIf(NODE is None, "node not installed: helper behaviour not executed")
class EscapeHelpersTest(unittest.TestCase):
    def _run(self, fn_src, fn_name):
        script = fn_src + "\nconst xs=" + json.dumps(SAMPLES) + ";\n" \
            "process.stdout.write(JSON.stringify(xs.map(" + fn_name + ")));"
        out = subprocess.run([NODE, "-e", script], capture_output=True, text=True,
                             timeout=30, check=True).stdout
        return json.loads(out)

    def _assert_inert(self, escaped, keep_quotes_raw=False):
        for raw, esc in zip(SAMPLES, escaped):
            self.assertNotIn("<", esc, raw)
            self.assertNotIn(">", esc, raw)
            if not keep_quotes_raw:
                self.assertNotIn('"', esc, raw)
                self.assertNotIn("'", esc, raw)
            # Arabic and other plain characters survive unchanged.
            for word in ("مرحبا", "عريض", "«اقتباس»", "{{template}}"):
                if word in raw:
                    self.assertIn(word, esc)
            # Decoding the entities gives back exactly the original text.
            back = (esc.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
                    .replace("&#39;", "'").replace("<br>", "\n").replace("&amp;", "&"))
            self.assertEqual(back, raw)

    def test_prototype_HX(self):
        self._assert_inert(self._run(_extract(PROTO, "HX"), "HX"))

    def test_index_cellText(self):
        self._assert_inert(self._run(_extract(INDEX, "_cellText"), "_cellText"))

    def test_index_esc_text_context(self):
        # _esc is only used in element-text context (no quotes needed there).
        self._assert_inert(self._run(_extract(INDEX, "_esc"), "_esc"), keep_quotes_raw=True)
        self.assertIsNone(re.search(r'="[^"]*_esc\(', INDEX))


class FixedSinksStaticTest(unittest.TestCase):
    def test_prototype_sinks_use_HX(self):
        for needle in (
            '<span class="score ${tier}">${HX(a.score)}</span>',
            "${st==null?(p.error?'ERR':'—'):HX(st)}",
            '<span class="score ${tierOf(u.score)}">${HX(u.score)}</span>',
            "budget <b style=\"color:${col}\">${HX(u)}/${HX(l)}</b>",
            "[job ${HX(sub.job_id)}]",
            "workers <b>${HX(stats.workers||0)}</b>",
        ):
            self.assertIn(needle, PROTO)
        for raw in ("${a.score}</span>", "[job ${sub.job_id}]", "${u}/${l}</b>"):
            self.assertNotIn(raw, PROTO)

    def test_index_elapsed_uses_esc(self):
        self.assertIn("_esc(h.elapsed_ms)", INDEX)


if __name__ == "__main__":
    unittest.main()
