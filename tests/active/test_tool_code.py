"""The offline ``code`` tool: marked vulnerable projects and look-alike safe ones, one-rule probes, what the report says about
each path, and the limits of reading a folder somebody else wrote."""
import json
import os
import re
import subprocess
import sys
import time

import pytest

from raven.active import cli, registry
from raven.active.code import Project, analyse, project as reading
from raven.active.session import coerce_params
from raven.active.tools import code as tool

from .code_samples import found, load, measure
from .code_samples.probes import CASES


def write(root, files):
    for name, text in files.items():
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
    return root


def scan(path, **params):
    result = tool.run(None, coerce_params(tool, {"path": str(path), **params}))
    json.dumps(result.to_dict())
    return result


def rows(files, **params):
    return analyse(Project(files), **params)[1]


# ── what it finds ────────────────────────────────────────────────────────────

SAMPLES = [(name, *sample) for name in ("dev_py.txt", "dev_php.txt", "dev_js.txt", "round2_py.txt", "round2_php.txt", "round2_js.txt", "round3_py.txt", "round3_php.txt", "round3_js.txt")
           for sample in load(name)]


@pytest.mark.parametrize("files,hits", [s[2:] for s in SAMPLES], ids=[f"{s[0][:-4]}-{s[1]}" for s in SAMPLES])
def test_sample(files, hits):
    assert found(files) == hits


def test_there_are_enough_samples_of_both_kinds():
    for lang in ("py", "php", "js"):
        dev = load(f"dev_{lang}.txt")
        assert sum(bool(h) for *_, h in dev) >= 15 and sum(not h for *_, h in dev) >= 15


def test_rules():
    bad = []
    for lang, file, text, cls in CASES:
        got = {c for c, _, _ in found({file: text})}
        if (cls in got) if not cls else (cls not in got):
            bad.append((lang, text, cls, got))
        elif not cls and got:
            bad.append((lang, text, cls, got))
    assert not bad


@pytest.mark.parametrize("lang,least,most_wrong", [("py", 13, 2), ("php", 14, 0), ("js", 12, 0)])
def test_held_out_samples_do_not_get_worse(lang, least, most_wrong):
    """The numbers measured once after the engine was done (17, 17 and 19 places); nothing was tuned on these."""
    good, missed, wrong = measure(f"held_{lang}.txt")
    assert len(good) >= least and len(wrong) <= most_wrong and len(good) + len(missed) == {"py": 17, "php": 17, "js": 19}[lang]


# ── what it says about a path ────────────────────────────────────────────────

FLASK = {
    "app.py": "from flask import Flask, request\nfrom store import find\napp = Flask(__name__)\n\n\n@app.get('/orders')\ndef orders():\n    name = request.args['name']\n    return {'rows': find(name)}\n",
    "store.py": "import sqlite3\n\n\ndef find(name):\n    sql = f\"select * from orders where name = '{name}'\"\n    return sqlite3.connect('a.db').execute(sql).fetchall()\n",
}


def test_steps_route_and_disproof():
    (c,) = rows(FLASK)
    assert (c["class"], c["file"], c["line"], c["function"], c["certainty"], c["severity"]) == ("sql", "store.py", 6, "find", "exact", "medium")
    assert [(s["file"], s["line"]) for s in c["steps"]] == [("app.py", 8), ("app.py", 9), ("store.py", 5), ("store.py", 6)]
    assert c["route"]["method"] == "GET" and c["route"]["path"] == "/orders"
    assert c["input"] == "request.args.name" and c["disproof"] and c["fix"] and c["cwe"] == "CWE-89"


@pytest.mark.parametrize("files,route", [
    ({"app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('go/<str:where>/', views.go)]\n",
      "app/views.py": "from django.http import HttpResponseRedirect\n\ndef go(request, where):\n    return HttpResponseRedirect(request.GET['next'])\n"}, "/go/"),
    ({"routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/run', [App\\Http\\Controllers\\RunController::class, 'run']);\n",
      "app/Http/Controllers/RunController.php": "<?php\nnamespace App\\Http\\Controllers;\nuse Illuminate\\Http\\Request;\nclass RunController extends Controller {\n  public function run(Request $request) { system('ls ' . $request->input('d')); }\n}\n"}, "/run"),
    ({"app.js": "const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\napp.get('/ping', (req, res) => {\n  exec('ping -c1 ' + req.query.host);\n});\n"}, "/ping"),
])
def test_the_route_it_belongs_to(files, route):
    (c,) = rows(files)
    assert c["route"]["path"].startswith(route)


def test_a_converter_in_the_route_file_cleans_the_parameter():
    views = "import os\n\ndef show(request, name):\n    os.system('ls ' + str(name))\n"
    urls = "from django.urls import path\nfrom . import views\nurlpatterns = [path('show/<%s:name>/', views.show)]\n"
    assert rows({"app/urls.py": urls % "str", "app/views.py": "from django.http import HttpResponse\n" + views})
    assert not rows({"app/urls.py": urls % "int", "app/views.py": "from django.http import HttpResponse\n" + views})


@pytest.mark.parametrize("files", [
    {"app.py": "from flask import request\n\ndef view(service):\n    service.launch_process(request.args['d'])\n", "jobs.py": "import os\n\n\nclass Service:\n    def launch_process(self, line):\n        os.system(line)\n"},
    {"app.php": "<?php\nclass Page {\n  function go() { $this->jobs->launch_process($_GET['d']); }\n}\n", "jobs.php": "<?php\nclass Service {\n  function launch_process($line) { system($line); }\n}\n"},
    {"app.js": "class Page {\n  go(req, res) { this.jobs.launchProcess(req.query.d); }\n}\n", "jobs.js": "const { exec } = require('child_process');\nclass Service {\n  launchProcess(line) { exec(line); }\n}\n"},
], ids=["py", "php", "js"])
def test_calls_by_name_only_say_so_and_weigh_less(files):
    (c,) = rows(files)
    assert c["certainty"] == "by name" and c["severity"] == "low" and any("name only" in d for d in c["disproof"])


def test_unknown_library_calls_are_only_listed_on_request(tmp_path):
    write(tmp_path, {"app.py": "import os\nimport strange\nfrom flask import request\n\ndef view():\n    os.system('ls ' + strange.treat(request.args['d']))\n"})
    plain, weak = scan(tmp_path), scan(tmp_path, weak=True)
    assert not plain.findings and len(plain.data["weak"]) == 1 and "weak" in plain.lines[1]
    assert weak.findings[0].detail["certainty"] == "assumed"


def test_conditions_on_the_way_are_shown():
    files = {"app.php": "<?php\nfunction run_it() {\n  if (!current_user_can('manage_options')) { wp_die(); }\n  system('ls ' . $_POST['d']);\n}\nadd_action('wp_ajax_run', 'run_it');\n"}
    (c,) = rows(files)
    assert [x["line"] for x in c["checks"]] == [3] and "current_user_can" in c["checks"][0]["code"]
    assert any("conditions are passed" in d for d in c["disproof"])


def test_wordpress_slashes_are_not_reported_as_an_injection():
    plugin = "<?php\n/* Plugin Name: A */\nadd_action('init', function () {\n  global $wpdb;\n  $n = %s;\n  $wpdb->query(\"delete from a where n = '$n'\");\n});\n"
    (quoted,) = rows({"a.php": plugin % "$_POST['n']"})
    (unslashed,) = rows({"a.php": plugin % "wp_unslash($_POST['n'])"})
    assert quoted["severity"] == "info" and any("slashes" in d for d in quoted["disproof"])
    assert unslashed["severity"] == "medium" and unslashed["score"] > quoted["score"] + 30


def test_a_cleaner_counts_only_for_its_own_class(tmp_path):
    write(tmp_path, {"a.php": "<?php\n$a = htmlspecialchars($_GET['a'], ENT_QUOTES);\necho $a;\nsystem('ls ' . $a);\n"})
    result = scan(tmp_path)
    assert [f.check_id for f in result.findings] == ["code.cmd"]
    assert [(r["class"], r["line"]) for r in result.data["ended_at_a_cleaner"]] == [("xss", 3)]


def test_results_are_never_more_than_tentative(tmp_path):
    write(tmp_path, {f"{title}/{n}": t for title, files, hits in load("dev_php.txt") if hits for n, t in files.items()})
    findings = scan(tmp_path).findings
    assert len(findings) >= 15 and {f.confidence for f in findings} == {"tentative"} and {f.severity for f in findings} <= {"medium", "low", "info"}


def test_the_same_folder_gives_the_same_answer():
    files = {f"{title}/{n}": t for title, files, _ in load("dev_js.txt") for n, t in files.items()}
    assert json.dumps(rows(files)) == json.dumps(rows(dict(reversed(files.items()))))


# ── command line and output ──────────────────────────────────────────────────

def test_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(registry, "TOOL_MODULES", ("code",))
    src = write(tmp_path / "src", FLASK)
    out, sarif = tmp_path / "out.json", tmp_path / "out.sarif"
    args = cli.parser().parse_args(["code", "--path", str(src), "--json", str(out), "--sarif", str(sarif)])
    assert cli.run_parsed(args) == 1                                       # needs no --scope
    finding = json.loads(out.read_text())["findings"][0]
    assert finding["check_id"] == "code.sql" and finding["url"] == "file://store.py#L6"
    assert "store.py:6" in sarif.read_text() or "store.py" in sarif.read_text()
    assert "store.py:6" in capsys.readouterr().out


def test_markdown_cannot_be_broken_by_the_code(tmp_path):
    write(tmp_path, {"a.php": "<?php\nsystem('ls `</script><img src=x>` ' . $_GET['a`b']);\n"})
    text = scan(tmp_path).data["markdown"]
    assert "## 1. " in text and "## Not covered" in text and "\n`" not in text
    for line in text.splitlines():
        assert line.replace("\\`", "").count("`") % 2 == 0 and "<" not in re.sub(r"`[^`]*`", "", line)


def test_filters(tmp_path):
    write(tmp_path, {"a.php": "<?php\nsystem($_GET['a']);\n", "b.php": "<?php\necho $_GET['a'];\n"})
    assert {f.check_id for f in scan(tmp_path).findings} == {"code.cmd", "code.xss"}
    assert [f.check_id for f in scan(tmp_path, classes=["xss"]).findings] == ["code.xss"]
    assert [f.check_id for f in scan(tmp_path, only=["a.php"]).findings] == ["code.cmd"]


@pytest.mark.parametrize("params,words", [({}, "--path is required"), ({"path": "/nowhere/at/all"}, "does not exist"), ({"path": ".", "classes": ["nope"]}, "unknown class"),
                                          ({"path": ".", "seconds": 0}, "seconds"), ({"path": ".", "seconds": 7201}, "seconds")])
def test_wrong_use(params, words):
    with pytest.raises(ValueError, match=words):
        tool.run(None, coerce_params(tool, params))


# ── limits ───────────────────────────────────────────────────────────────────

def test_links_out_of_the_folder_are_not_followed(tmp_path):
    outside = write(tmp_path / "outside", {"secret.php": "<?php\nsystem($_GET['outside']);\n"})
    src = write(tmp_path / "src", {"a.php": "<?php\nsystem($_GET['a']);\n"})
    os.symlink(outside, src / "folder")
    os.symlink(outside / "secret.php", src / "file.php")
    os.symlink(src, src / "loop")
    result = scan(src)
    assert [f.url for f in result.findings] == ["file://a.php#L2"] and "secret.php" not in json.dumps(result.data)
    assert any("symbolic link" in n for n in result.data["notes"])


def test_nothing_in_the_folder_is_run(tmp_path):
    flag = tmp_path / "ran"
    src = write(tmp_path / "src", {n: f"import pathlib\npathlib.Path({str(flag)!r}).touch()\nfrom flask import request\n" for n in ("conftest.py", "json.py", "app.py", "setup.py", "sitecustomize.py", "raven/__init__.py")})
    code = "import sys; from raven.active import cli; sys.exit(cli.main(['code', '--path', '.']))"
    env = {**os.environ, "PYTHONPATH": str(reading.Path(reading.__file__).parents[3]), "PYTHONSAFEPATH": "1"}
    done = subprocess.run([sys.executable, "-c", code], cwd=src, env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert not flag.exists()


def test_file_limits_are_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(reading, "MAX_FILES", 3)
    monkeypatch.setattr(reading, "MAX_FILE_BYTES", 200)
    write(tmp_path, {f"f{i}.php": "<?php\nsystem($_GET['a']);\n" for i in range(5)} | {"a_big.php": "<?php\n" + "// x\n" * 100})
    result = scan(tmp_path)
    assert len(result.findings) == 3
    assert any("over 200 bytes" in n for n in result.data["notes"]) and "2 left out: over the limit for the whole folder" in result.data["notes"]


def test_the_time_limit_is_reported(tmp_path, monkeypatch):
    write(tmp_path, {f"f{i}.php": "<?php\nsystem($_GET['a']);\n" for i in range(5)})
    monkeypatch.setattr(tool, "analyse", lambda project, seconds: analyse(project, 1e-9))
    assert any("time limit was reached: 5 of 5" in n for n in scan(tmp_path).data["notes"])


def test_what_was_not_understood_is_listed(tmp_path):
    write(tmp_path, {"broken.py": "from flask import request\ndef x(:\n  request.args\n", "odd.js": "const a = req.query.a;\nlet = = ;\nrequire('child_process').exec(a);\n", "page.html": "<p>", "main.go": "package main"})
    files = scan(tmp_path).data["files"]
    assert "broken.py" in files["not_parsed"] and files["not_understood"][0]["file"] == "odd.js" and files["other_languages"]


def test_one_bad_place_does_not_hide_the_rest():
    engine, out = analyse(Project({"odd.js": "const { exec } = require('child_process');\nlet = = ;\napp.get('/', (req, res) => {\n  exec(req.query.a);\n});\n"}))
    assert engine.project.odd and [(c["class"], c["line"]) for c in out] == [("cmd", 4)]


@pytest.mark.parametrize("file,text", [
    ("a.js", "const a = " + "(" * 20000 + "req.query.a"), ("a.js", "x = " + "[" * 5000 + "]" * 5000 + "; eval(req.query.a)"), ("a.jsx", "const a = " + "<a>" * 4000), ("a.js", "`${" * 3000),
    ("a.js", "a = req.query.a" + " + a" * 30000 + "; eval(a)"), ("a.php", "<?php\n" + "if ($_GET['a']) {" * 3000), ("a.php", "<?php\n$a = \"" + "{$a[" * 5000), ("a.php", "<?php\n$a = <<<X\n" + "$a" * 50000),
    ("a.py", "from flask import request\n" + "x = " + "-" * 3000 + "1\n"), ("a.py", "from flask import request\nx = request.args['a']\n" + "x = x + x\n" * 3000 + "eval(x)\n"),
    ("a.js", "\n".join(f"function f{i}(a) {{ f{i + 1}(a); f{i + 2}(a); }}" for i in range(600)) + "\nfunction f600(a) { eval(a); }\nf0(req.query.a);"), ("a.js", "/" * 9999), ("a.php", "<?php /*" + "*" * 99999),
], ids=range(13))
def test_hostile_input_ends_quickly(file, text):
    start = time.monotonic()
    engine, _ = analyse(Project({file: text}), 20)
    assert time.monotonic() - start < 15 and not engine.errors


def test_secrets_in_the_code_are_not_repeated(tmp_path):
    key = "AKIA" + "IOSFODNN7" + "ABCDEFG"
    write(tmp_path, {"a.php": f"<?php\nsystem('deploy --key={key} ' . $_GET['a']);\n"})
    result = scan(tmp_path)
    assert result.findings and key not in json.dumps(result.to_dict())
