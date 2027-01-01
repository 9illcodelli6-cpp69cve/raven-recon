"""``patchdiff``: what a change did, on small repositories written for this test. Each positive case has a harmless twin."""
import json
import random
import time

import pytest

from raven.active import registry
from raven.active.cli import main
from raven.active.engine import merge_findings
from raven.active.gitread import signals as sg
from raven.active.gitread.code import functions
from raven.active.gitread.diff import Change, hunks, lines_of, read_patch
from raven.active.gitread.objects import GitError
from raven.active.gitread.survey import examine, screen, settle_moves
from raven.active.routes.lex import Src
from raven.active.session import coerce_params
from raven.active.tools import patchdiff as tool

from .gitmaker import Maker

KEY = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3gH5"


def run(path, **params):
    result = tool.run(None, coerce_params(tool, {"path": str(path), **params}))
    json.dumps(result.to_dict())
    assert all(f.confidence == "tentative" and f.severity in ("info", "low") and f.detail["check_by_hand"] and f.detail["not_tested"] for f in result.findings)
    return result


def kinds(path, old, new, status="changed"):
    """``{signal kind: text}`` of a change of one file."""
    items = examine(Change(path, hunks=hunks(old, new), before=old, after=new, status=status))
    return {s.kind: s.text for it in items for s in it.signals if s.weight >= 1}


# ── differences ──────────────────────────────────────────────────────────────

def test_hunks_rebuild_the_new_text():
    rng = random.Random(5)
    for _ in range(600):
        a = [rng.choice("abcdefgh") for _ in range(rng.randint(0, 30))]
        b = list(a)
        for _ in range(rng.randint(0, 6)):
            if b and rng.random() < 0.5:
                b.pop(rng.randrange(len(b)))
            else:
                b.insert(rng.randint(0, len(b)), rng.choice("abcxyz"))
        out = list(a)
        for h in reversed(hunks("\n".join(a), "\n".join(b))):
            assert out[h.a - 1:h.a - 1 + len(h.old)] == h.old and b[h.b - 1:h.b - 1 + len(h.new)] == h.new
            out[h.a - 1:h.a - 1 + len(h.old)] = h.new
        assert out == lines_of("\n".join(b)) or not any(b)


def test_two_large_unlike_texts_stay_fast():
    rng, t = random.Random(1), time.monotonic()
    hunks("".join(rng.choice("ab") + "\n" for _ in range(40_000)), "".join(rng.choice("ab") + "\n" for _ in range(40_000)))
    assert time.monotonic() - t < 3


PATCH = '''From 1234 Mon Sep 17 00:00:00 2001
Subject: [PATCH] tidy the reader

diff --git a/app/files.py b/app/files.py
index 1..2 100644
--- a/app/files.py
+++ b/app/files.py
@@ -3,4 +3,6 @@ import os
 def read(name):
     path = os.path.join(ROOT, name)
+    if not os.path.realpath(path).startswith(ROOT):
+        raise NotFound()
     return open(path).read()
 
@@ -20,2 +22,1 @@
--- a/x
 keep
diff --git a/old.py b/new.py
similarity index 100%
rename from old.py
rename to new.py
diff --git a/run.sh b/run.sh
old mode 100644
new mode 100755
'''


def test_read_patch():
    changes, head = read_patch(PATCH)
    assert [(c.path, c.was, c.status, len(c.hunks)) for c in changes] == [("app/files.py", "", "changed", 2), ("new.py", "old.py", "renamed", 0), ("run.sh", "", "changed", 0)]
    first, second = changes[0].hunks
    assert (first.b, len(first.new), first.old, first.before[0]) == (5, 2, [], "def read(name):")
    assert second.old == ["-- a/x"] and changes[2].mode == (0o100644, 0o100755) and "tidy" in head
    plain, _ = read_patch("--- a.py\t2020-01-01\n+++ b.py\t2020-01-01\n@@ -1 +1 @@\n-x\n+y\n")
    assert plain[0].path == "b.py" and plain[0].hunks[0].old == ["x"]
    with pytest.raises(GitError):
        read_patch("nothing here")


def test_hostile_patches_end():
    t = time.monotonic()
    for text in ("--- a.py\n+++ b.py\n@@ -999999999,999999999 +999999999,999999999 @@\n-if x:\n+y\n", "--- a.py\n+++ b.py\n" + "@@ -1 +1 @@\n-a\n+b\n" * 20_000,
                 "diff --git a/" + "x" * 100_000 + "\n--- a/a.py\n+++ b/a.py\n@@ -0,0 +1,1 @@\n+" + "(" * 50_000 + "\n"):
        for c in read_patch(text)[0]:
            examine(c)
            screen(c)
    with pytest.raises(GitError, match="more than"):
        read_patch("diff --git a/x b/x\n" * 6000)
    assert time.monotonic() - t < 12


# ── signals, each with a twin that says nothing ──────────────────────────────

PY = '''from app import login_required, route
@route("/a")
@login_required
def show(id):
    return db.get(id)

@route("/b")
def other(id):
    return 1
'''


def test_guard_removed_and_added():
    gone = PY.replace("@login_required\n", "")
    assert "login_required" in kinds("app/a.py", PY, gone)["guard_removed"]
    assert "login_required" in kinds("app/a.py", gone, PY)["guard_added"]
    assert kinds("app/a.py", PY, PY.replace("db.get(id)", "db.get(id)  # login_required is needed")) == {}
    assert kinds("app/a.py", PY, PY.replace("# x", "").replace("\n\n@route", "\n\n# requireAuth(user) is not needed\n@route")) == {}


@pytest.mark.parametrize("path, with_guard, guard", [
    ("src/a.js", 'router.delete("/x/:id", requireAdmin, async (req, res) => {\n  await db.remove(req.params.id);\n  res.end();\n});\n', "requireAdmin, "),
    ("src/a.ts", 'export async function remove(req: Request, res: Response) {\n  await checkPermission(req.user, "delete");\n  await db.remove(req.params.id);\n}\n', '  await checkPermission(req.user, "delete");\n'),
    ("A.java", 'class A {\n  @PreAuthorize("hasRole(1)")\n  @DeleteMapping("/x")\n  public void remove(long id) {\n    repo.delete(id);\n  }\n}\n', '  @PreAuthorize("hasRole(1)")\n'),
    ("A.cs", 'class A {\n  [Authorize]\n  [HttpDelete("x")]\n  public void Remove(int id) {\n    repo.Delete(id);\n  }\n}\n', "  [Authorize]\n"),
    ("a.go", 'package a\n\nfunc (s *Server) remove(w http.ResponseWriter, r *http.Request) {\n\tif !s.isAdmin(r) {\n\t\treturn\n\t}\n\ts.db.Delete(r.PathValue("id"))\n}\n', "\tif !s.isAdmin(r) {\n\t\treturn\n\t}\n"),
    ("a.php", "<?php\nfunction remove($id) {\n  $this->authorize('delete', $id);\n  Item::destroy($id);\n}\n", "  $this->authorize('delete', $id);\n"),
    ("a.rb", "class A\n  before_action :authenticate_user!\n  def destroy\n    authorize! :destroy, @item\n    @item.destroy\n  end\nend\n", "    authorize! :destroy, @item\n"),
    ("a.rs", 'fn remove(id: i32, user: User) -> Reply {\n    require_admin(&user);\n    db.delete(id)\n}\n', "    require_admin(&user);\n"),
])
def test_guards_per_language(path, with_guard, guard):
    bare = with_guard.replace(guard, "")
    assert bare != with_guard
    assert kinds(path, with_guard, bare).keys() & {"guard_removed", "check_removed"}, kinds(path, with_guard, bare)
    assert kinds(path, bare, with_guard).keys() & {"guard_added", "check_added"}
    spaced = with_guard.replace("\n", "\n\n").replace("(", "( ")
    assert not {k for k in kinds(path, with_guard, spaced) if "guard" in k or "check" in k}


def test_names_that_only_sound_like_guards():
    old = "package a\nfunc f() {\n\tx()\n}\n"
    for call in ("s.principalForToken(t)", "NewGuardedClient(w)", "recordAuthExchange(a)", "os.IsPermission(err)", "u.EscapedPath()", "ed25519.PublicKey(x)", "canReapTask(id)"):
        assert kinds("a.go", old, old.replace("x()", call)) == {}, call
    page = "function A() {\n  return <p>\n    Use the proxy.\n  </p>;\n}\n"
    assert kinds("a.tsx", page, page.replace("Use the proxy.", "Send credentials (if needed) with requireAuth (see docs)")) == {}


def test_conditions():
    base = "def read(name, user):\n    path = join(ROOT, name)\n{}    return load(path)\n"
    for cond, what in (("if not path.startswith(ROOT):", "file path"), ("if item.owner != user.id:", "who asks"), ("if '..' in name:", "file path"), ("if len(name) > 200:", "size"), ("if host in BLOCKED_HOSTS:", "address")):
        assert what in kinds("a.py", base.format(""), base.format(f"    {cond}\n        raise Denied()\n"))["check_added"], cond
    for cond in ("if err is None:", "if not name:", "if result == 3:"):
        assert kinds("a.py", base.format(""), base.format(f"    {cond}\n        return 1\n")) == {}, cond
    assert kinds("a.py", base.format(""), base.format("    if item.owner != user.id:\n        log(user)\n")) == {}      # it stops nothing
    go = "package a\nfunc f() error {\n{}\treturn nil\n}\n"
    assert kinds("a.go", go.replace("{}", ""), go.replace("{}", "\tif _, err := connect(root.path); err != nil {\n\t\treturn err\n\t}\n")) == {}


@pytest.mark.parametrize("path, weak, safe, what", [
    ("a.py", "subprocess.run('tar x ' + name, shell=True)", "subprocess.run(['tar', 'x', name])", "shell"),
    ("a.py", "yaml.load(text)", "yaml.safe_load(text)", "rebuilt"),
    ("a.js", "box.innerHTML = name;", "box.textContent = name;", "HTML"),
    ("a.go", 'if r.Token != token {', "if subtle.ConstantTimeCompare(a, b) != 1 {", "compared"),
    ("a.py", "cur.execute(f\"SELECT * FROM t WHERE id={id}\")", "cur.execute('SELECT * FROM t WHERE id=?', (id,))", "SQL"),
    ("a.go", "c := tls.Config{InsecureSkipVerify: true}", "c := tls.Config{}", "certificates"),
    ("a.blade.php", "<p>{!! $name !!}</p>", "<p>{{ $name }}</p>", "HTML"),
    ("a.erb", "<%= raw(name) %>", "<%= name %>", "HTML"),
])
def test_rewrites_both_ways(path, weak, safe, what):
    wrap = lambda body: ("package a\nfunc f() {\n\t" + body + "\n}\n") if path.endswith("go") else "a\n" + body + "\nb\n"
    assert what in kinds(path, wrap(weak), wrap(safe))["hardened"]
    assert what in kinds(path, wrap(safe), wrap(weak))["weakened"]
    assert not kinds(path, wrap(weak), wrap(weak).replace("a\n", "c\n", 1)).keys() & {"hardened", "weakened"}


def test_calls_permissions_escaping():
    k = kinds("a.py", "def f(a):\n    os.system('ls')\n", "def f(a):\n    os.system('ls ' + a)\n")
    assert "starts a program" in k["sink_added"] and "sink_added" not in kinds("a.py", "def f(a):\n    x()\n", "def f(a):\n    os.system('ls')\n")
    k = kinds("a.php", "<?php function f($a) { echo htmlspecialchars($a); }", "<?php function f($a) { echo $a; }")
    assert "htmlspecialchars" in k["escape_removed"]
    k = kinds("a.js", 'r.post("/x", requirePermission("admin.write"), h);\n', 'r.post("/x", requirePermission("user.read"), h);\n')
    assert '"admin.write"' in k["permission_changed"] and '"user.read"' in k["permission_changed"]
    k = kinds("A.java", "class A {\n  @GetMapping\n  void f() { x(); }\n}\n", "class A {\n  @GetMapping\n  @PermitAll\n  void f() { x(); }\n}\n")
    assert "opens access" in k["public_added"]


def test_new_deleted_and_renamed_functions():
    new = PY + "\n@login_required\ndef third(x):\n    if x.owner != user.id:\n        raise Denied()\n    return 1\n"
    assert not kinds("app/a.py", PY, new)                    # a new function repairs nothing
    assert not kinds("app/a.py", new, PY)                    # and with a deleted one its guard may go
    body = "    a = load(id)\n    b = a.parts(1)\n    c = b.join(a.rest)\n    d = c.strip().lower()\n    return render(d, a, b)\n"
    old = "@login_required\ndef show(id):\n" + body
    assert "guard_removed" in kinds("a.py", old, "def show_item(id):\n" + body)


def test_a_guard_that_moved_is_not_gone():
    old = {"a.py": "def f(x):\n    require_admin(x.user)\n    return 1\n", "b.py": "def g(x):\n    return 2\n"}
    new = {"a.py": "def f(x):\n    return g(x)\n", "b.py": "def g(x):\n    require_admin(x.user)\n    return 2\n"}
    changes = [Change(p, hunks=hunks(old[p], new[p]), before=old[p], after=new[p]) for p in old]
    items = [it for c in changes for it in examine(c)]
    settle_moves(items, changes)
    lost = next(s for it in items for s in it.signals if s.kind == "guard_removed")
    assert lost.weight < 2 and "b.py:2: moved" in lost.text


def test_dependencies_and_tests():
    k = kinds("package.json", '{\n "lodash": "^4.17.20",\n "x": "2.0.0"\n}\n', '{\n "lodash": "^4.17.21",\n "x": "1.9.0"\n}\n')
    assert "lodash 4.17.20 -> 4.17.21" in k["dependency_changed"] and "x 2.0.0 -> 1.9.0" in k["dependency_downgraded"]
    for name, a, b in (("go.mod", "\tgolang.org/x/net v0.1.0\n", "\tgolang.org/x/net v0.2.0\n"), ("requirements.txt", "flask==2.0\n", "flask==2.1\n"), ("Gemfile", 'gem "rack", "2.0"\n', 'gem "rack", "2.1"\n'),
                       ("Cargo.toml", 'serde = "1.0.1"\n', 'serde = "1.0.2"\n'), ("Dockerfile", "FROM alpine:3.18\n", "FROM alpine:3.19\n")):
        assert "dependency_changed" in kinds(name, a, b), name
    assert not kinds("package.json", '{\n "name": "a"\n}\n', '{\n "name": "b"\n}\n')
    k = kinds("tests/test_files.py", "x = 1\n", "x = 1\ndef test_read_rejects_path_traversal():\n    pass\ndef test_sum():\n    pass\n")
    assert list(k) == ["test_added"] and "path_traversal" in k["test_added"]


def test_functions_of_each_language():
    for lang, text, want in (
            ("py", "@d\ndef a():\n  def b(): pass\n  return 1\nx()\n", [("a", 1, 4), ("b", 3, 3)]),
            ("go", "package a\nfunc (s *S) or(a int) (int, error) {\n}\nfunc G[T any](x T) {}\n", [("or", 2, 3), ("G", 4, 4)]),
            ("js", "const a = async (x) => {\n y();\n}\nclass B {\n  c() {\n  }\n}\n", [("a", 1, 3), ("c", 5, 6)]),
            ("rb", "def a\n  b if c\nend\n", [("a", 1, 3)])):
        assert [(f.name, f.line, f.end) for f in functions(Src("f", text, lang))] == want, lang


# ── whole repositories ───────────────────────────────────────────────────────

APP = '''from flask import Flask
from .auth import login_required
from .files import read_file
app = Flask(__name__)

@app.route("/files/<name>")
def download(name):
    return read_file(name)

@app.route("/items/<int:id>", methods=["DELETE"])
@login_required
def remove(id):
    return store.delete(id)
'''
FILES = '''import os

def read_file(name):
    path = os.path.join(ROOT, name)
    info = describe(path)
    audit("read", path, info.size)
    with open(path, "rb") as f:
        return respond(f.read(), info.kind)

def read_preview(name):
    target = os.path.join(ROOT, name)
    info = describe(target)
    audit("preview", target, info.size)
    with open(target, "rb") as f:
        return respond(f.read(), info.kind)
'''
CHECK = '''    if not os.path.realpath(path).startswith(ROOT):
        raise NotFound()
'''
FIXED = FILES.replace('    info = describe(path)\n', CHECK + '    info = describe(path)\n')


@pytest.fixture
def project(tmp_path):
    m = Maker(tmp_path / "project")
    m.commit({"app/views.py": APP, "app/files.py": FILES, "requirements.txt": "flask==2.0.1\n"}, "first")
    return m


def found(result, kind):
    return [f for f in result.findings if f.check_id == "patchdiff." + kind]


def test_two_versions_routes_and_sibling(project):
    project.tag("v1", annotated=True)
    project.commit({"app/files.py": FIXED, "requirements.txt": "flask==2.0.2\n", "tests/test_files.py": "def test_path_traversal_is_refused():\n    pass\n", "README.md": "if admin: requireAuth()\n"}, "tidy")
    project.tag("v2")
    r = run(project.top, old="v1", new="v2")
    top = r.data["changes"][0]
    assert (top["file"], top["function"]) == ("app/files.py", "read_file") and "check_added" in [s["kind"] for s in top["signals"]]
    assert top["routes"][0]["route"] == "GET /files/{name}" and top["routes"][0]["how"] == "download -> read_file" and top["routes"][0]["guards"] == []
    assert [s["function"] for s in top["siblings"]] == ["read_preview"]
    assert top["commits"] == [project.head.hex()[:12]] and "path_traversal" in r.data["tests"][0]["text"]
    fixed, sibling = found(r, "fixed_later")[0], found(r, "unfixed_sibling")[0]
    assert "GET /files/{name}" in fixed.evidence and fixed.url == "file://app/files.py#L5" and "old code" in fixed.detail["check_by_hand"]
    assert "read_preview" in sibling.evidence and "app/files.py" in sibling.url
    assert len(merge_findings(r.findings)) == len(r.findings) and "README" not in json.dumps(r.data["changes"])
    assert any("not a vulnerability" in x for x in r.lines)


def test_no_sibling_when_both_were_repaired(project):
    both = FIXED.replace("    info = describe(target)\n", CHECK.replace("path", "target").replace("os.target", "os.path") + "    info = describe(target)\n")
    project.commit({"app/files.py": both}, "tidy")
    r = run(project.top, new="HEAD")
    assert r.data["changes"] and not found(r, "unfixed_sibling")
    project.commit({"app/files.py": both.replace('"preview"', '"look"')}, "rename")
    assert not run(project.top, new="HEAD").findings and not found(run(project.top, history=10), "unfixed_sibling")


def test_guard_lost_between_versions(project):
    project.commit({"app/views.py": APP.replace("@login_required\n", "")}, "simplify")
    r = run(project.top, new="HEAD")
    f = found(r, "guard_removed")[0]
    assert f.severity == "low" and f.cwe == "CWE-862" and "DELETE /items/{id}" in f.evidence and f.param == "remove"
    assert "second account" in f.detail["check_by_hand"]


def test_history_quiet_and_named_fixes(project):
    quiet = project.commit({"app/files.py": FIXED}, "tidy up the reader")
    project.commit({"app/views.py": APP + "\n# end\n"}, "comment")
    named = project.commit({"app/views.py": APP.replace('DELETE"])\n', 'DELETE"])\n').replace("def download", "@login_required\ndef download")}, "Security: download needs a login (CVE-2024-1)")
    r = run(project.top)
    fixes = {f["commit"]: f for f in r.data["history"]["fixes"]}
    assert set(fixes) == {quiet[:12], named[:12]}
    assert fixes[quiet[:12]]["message_names_it"] == "" and fixes[named[:12]]["message_names_it"] == "security"
    assert [s["function"] for s in fixes[quiet[:12]]["siblings"]] == ["read_preview"]
    assert [f.detail["commit"] for f in found(r, "quiet_fix")] == [quiet[:12]]
    assert r.data["history"]["commits"] == 4 and run(project.top, history=1).data["history"]["commits"] == 1


def test_vanished_guard_and_its_twins(project):
    bare = APP.replace("@login_required\n", "")
    gone = project.commit({"app/views.py": bare}, "simplify")
    project.commit({"app/files.py": FILES + "\n"}, "later work")
    r = run(project.top)
    (row,) = r.data["history"]["vanished_guards"]
    assert row["commit"] == gone[:12] and row["at"] == "app/views.py:10" and row["routes"][0]["route"] == "DELETE /items/{id}"
    assert found(r, "vanished_guard")[0].evidence.startswith("guard is gone: login_required")
    project.commit({"app/views.py": bare.replace("def remove(id):\n", "def remove(id):\n    require_admin(current_user)\n")}, "another guard")
    assert not run(project.top).data["history"]["vanished_guards"]
    below = bare.replace("return store.delete(id)", "return really_remove(id)") + "\ndef really_remove(id):\n    require_admin(current_user)\n    return store.delete(id)\n"
    project.commit({"app/views.py": below}, "asked one call further down")
    assert not run(project.top).data["history"]["vanished_guards"]
    project.commit({"app/views.py": bare[:bare.index('@app.route("/items')]}, "no more deleting")
    assert not run(project.top).data["history"]["vanished_guards"]


def test_reverted_fix(project):
    fix = project.commit({"app/files.py": FIXED}, "check the path")
    back = project.commit({"app/files.py": FILES}, f'Revert "check the path"\n\nThis reverts commit {fix}.')
    (row,) = run(project.top).data["history"]["reverted"]
    assert (row["commit"], row["reverts"]) == (back[:12], fix[:12]) and "file path" in " ".join(row["what"])
    project.commit({"app/files.py": FILES + "# x\n"}, 'Revert "comment"')
    assert len(run(project.top).data["history"]["reverted"]) == 1


def test_credentials_only_in_old_commits_are_shown_masked(project):
    at = project.commit({"deploy/env.sh": f"export A=1\nexport GITHUB_TOKEN={KEY}\n"}, "deploy")
    r = run(project.top)
    assert r.data["history"]["old_secrets"] == []              # the present tree still holds it: not this tool's business
    project.commit({"deploy/env.sh": "export A=1\n"}, "clean")
    r = run(project.top)
    (row,) = r.data["history"]["old_secrets"]
    assert (row["commit"], row["file"], row["line"], row["test"], row["looked_up"]) == (at[:12], "deploy/env.sh", 2, False, True)
    text = json.dumps(r.to_dict()) + "\n".join(r.lines) + json.dumps([f.to_dict() for f in r.findings])
    assert KEY not in text and KEY[6:20] not in text and "fingerprint" in found(r, "old_secret")[0].evidence
    assert "Do not use it" in found(r, "old_secret")[0].detail["check_by_hand"]
    project.commit({"docs/moved.txt": f"token {KEY}\n"}, "it came back elsewhere")
    assert run(project.top).data["history"]["old_secrets"] == []


def test_a_short_old_password_is_not_lost_to_a_chance_match(project):
    line = "DB = 'postgres://app:q7Zx@db.internal/app'\n"
    project.commit({"conf.py": line, "words.txt": "aq7Zxb\n"}, "a")
    assert not run(project.top).data["history"]["old_secrets"]
    project.commit({"conf.py": "DB = env('DB')\n"}, "b")
    r = run(project.top)
    assert [s["file"] for s in r.data["history"]["old_secrets"]] == ["conf.py"] and "q7Zx" not in json.dumps(r.to_dict())


def test_credentials_in_shown_code_are_withheld(project):
    views = APP.replace("def download(name):\n", f'def download(name):\n    if request.token != "{KEY}":\n        abort(403)\n')
    project.commit({"app/views.py": views}, "x")
    r = run(project.top, new="HEAD", history=5)
    assert r.data["changes"][0]["signals"][0]["kind"] == "check_added"
    assert KEY not in json.dumps(r.to_dict()) + "\n".join(r.lines)
    guard = f'def download(name):\n    require_token(request, "{KEY}")\n'
    fix = project.commit({"app/views.py": APP.replace("def download(name):\n", guard)}, "y")
    project.commit({"app/views.py": APP}, f"Revert it\n\nThis reverts commit {fix}.")
    r = run(project.top, history=9)
    assert r.data["history"]["reverted"] and r.data["history"]["vanished_guards"] and KEY not in json.dumps(r.to_dict()) + "\n".join(r.lines)


def test_patch_file_against_a_clone(project, tmp_path):
    lines = [f"@@ -3,3 +3,5 @@\n def read_file(name):\n     path = os.path.join(ROOT, name)\n" + "".join("+" + x + "\n" for x in CHECK.splitlines()) + "     info = describe(path)\n"]
    patch = "fix reader\n\ndiff --git a/app/files.py b/app/files.py\n--- a/app/files.py\n+++ b/app/files.py\n" + lines[0]
    r = run(project.top, patch=patch)
    assert "still has the old code" in r.data["patch_state"] and [s["function"] for s in r.data["changes"][0]["siblings"]] == ["read_preview"]
    assert r.data["changes"][0]["function"] == "read_file" and "history" not in r.data
    project.commit({"app/files.py": "# moved down\n\n" + FIXED}, "apply")
    r = run(project.top, patch=patch)
    assert "already in this tree" in r.data["patch_state"] and r.data["changes"][0]["line"] == 7
    f = tmp_path / "fix.diff"
    f.write_text(patch)
    alone = run(f)
    assert "check_added" in [s["kind"] for s in alone.data["changes"][0]["signals"]] and alone.data["changes"][0]["line"] == 5 and "only the lines of the patch" in alone.data["notes"][0]
    other = run(project.top, patch=patch.replace("describe(path)", "nothing(alike)"))
    assert "fit neither way" in other.data["patch_state"]


def test_modes_links_submodules_and_merges(project):
    base = project.head
    (project.git / "refs/heads/side").write_text(base.hex())
    project.commit({"run.py": ("x = 1\n", 0o100644)}, "a")
    one = project.head
    project.commit({"run.py": ("x = 1\n", 0o100755), "out": ("../../etc/passwd", 0o120000)}, "b")
    r = run(project.top, new="HEAD")
    assert {s["kind"] for c in r.data["changes"] for s in c["signals"]} == {"mode_changed", "link_added"} and "../../etc/passwd" in found(r, "link_added")[0].evidence
    project.commit({"app/files.py": FIXED}, "merge", parents=[project.head, one])
    r = run(project.top, history=50)
    assert any("merges" in n for n in r.data["notes"]) and not r.data["history"]["fixes"]
    project.files["lib"] = (0o160000, b"\7" * 20)
    project.commit({}, "module")
    assert any("submodules" in n for n in run(project.top, new="HEAD").data["notes"])


def test_bulk_commits_vendored_code_and_filters(project):
    project.commit({f"gen/a{i}.py": PY for i in range(3)} | {"vendor/x/a.py": FILES, "node_modules/y/a.js": "x"}, "import")
    project.commit({"vendor/x/a.py": FIXED}, "update")
    assert not run(project.top, new="HEAD").data["changes"]
    project.commit({f"many/f{i}.py": "x = 1\n" for i in range(405)}, "bulk")
    assert any("more than 400 files" in n for n in run(project.top, history=5).data["notes"])
    project.commit({"app/files.py": FIXED}, "x")
    assert run(project.top, new="HEAD", only=["app/"]).data["changes"] and not run(project.top, new="HEAD", only=["lib/"]).data["changes"]


def test_time_limit_reports_what_was_not_read(project, monkeypatch):
    for i in range(6):
        project.commit({"app/files.py": FIXED if i % 2 else FILES + f"# {i}\n"}, f"c{i}")
    from raven.active.gitread import objects, survey
    real, calls = survey.screen, []

    def slow(change):
        calls.append(change)
        if len(calls) == 3:
            raise objects.Spent("the time limit of the run was reached")
        return real(change)
    monkeypatch.setattr(survey, "screen", slow)
    r = run(project.top)
    assert any("2 of 7 commits were read" in n for n in r.data["notes"]) and r.data["history"]["commits"] == 2


def test_bad_parameters(project, tmp_path):
    for params in ({"old": "nope"}, {"history": -1}, {"history": 10 ** 9}, {"seconds": 0}, {"old": "HEAD", "patch": "--- a\n+++ b\n"}, {"new": "HEAD"}):
        with pytest.raises(ValueError):
            run(project.top, **params)                      # the last: the first commit has no parent
    with pytest.raises(ValueError):
        run(tmp_path / "nothing")
    f = tmp_path / "a.diff"
    f.write_text(PATCH)
    with pytest.raises(ValueError):
        run(f, old="v1")


def test_command_line_changes_nothing_in_the_clone(project, tmp_path, capsys):
    project.commit({"app/files.py": FIXED}, "tidy \x1b[31mred\x1b[0m \u202e <img src=x>")
    before = {str(p): (p.stat().st_mtime_ns, p.stat().st_size) for p in project.top.rglob("*")}
    out = tmp_path / "out.json"
    assert main(["patchdiff", str(project.top), "--new", "HEAD", "--history", "5", "--json", str(out), "-q"]) == 0
    text = capsys.readouterr().out
    assert "app/files.py" in text and "\x1b" not in text and "\u202e" not in text
    assert json.loads(out.read_text())["data"]["changes"]
    assert {str(p): (p.stat().st_mtime_ns, p.stat().st_size) for p in project.top.rglob("*")} == before
    assert main(["patchdiff", str(tmp_path), "-q"]) == 2
    assert registry.tools()["patchdiff"] is tool and not tool.NEEDS_TARGET


def test_patterns_stay_fast_on_long_lines():
    t = time.monotonic()
    for row in ("select " * 60, "'" * 400, "a.b" * 130, "$wpdb->" * 60, "token" * 80, '"select from ' * 30, "verify" + " " * 380 + "="):
        sg.rewrites([row] * 150, ["x"] * 150)
        sg.rewrites(["x"], [row] * 150)
        sg.dependencies([row] * 50, [row + "1"] * 50)
        sg.tests([], [row] * 50, 1)
        sg.NAMED.search(row * 50)
    assert time.monotonic() - t < 8
