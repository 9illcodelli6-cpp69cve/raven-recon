import ast
import base64
import json
import re
import struct
import time
import zlib

import pytest

from raven import toolkit
from raven.scope import Scope
from raven.toolkit import OpContext, PARAM_TYPES
from raven.toolkit import ops_extra_analyzers as extra

ORIGINAL_BUILTINS = tuple(toolkit.BUILTIN_MODULES)
WRAPPED = ("iac_review", "ci_workflow", "dependency_manifest", "html_intel", "websocket_inspect")
OPS = extra.operations()
IDS = [op.id for op in OPS]
SIGNAL_KEYS = {"analyzer", "kind", "title", "severity", "confidence", "evidence", "location"}
# A fake secret assembled from pieces; it must never show up in any output.
SECRET = "Zx9" + "qLm4Tv7" * 4
EPOCH_2026 = 1767225600.0     # 2026-01-01T00:00:00Z
EXAMPLE_HOST_SUFFIXES = ("example.com", "example.net", "example.org")
HOSTILE = {
    "control": "\x00\x01\x1b[31m\x7f\u202e\ufeff<>{}[]\"'`${\\" * 200,
    "brackets": "{[(<" * 30_000,
    "long_line": "A" * 200_000 + "\n" + "=" * 2_000,
    "quotes": "\"'`/*//<!--<![CDATA[" * 6_000,
    "nested_yaml": ("a:\n" + "".join("  " * i + "- b:\n" for i in range(1, 60))) * 40,
}
MASK = b"\x11\x22\x33\x44"


@pytest.fixture(autouse=True)
def _own_registry(monkeypatch):
    # Only this module is loaded, so sibling modules cannot affect these tests.
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_extra_analyzers",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(name, params=None, **context):
    ctx = OpContext(**context) if context else None
    out = toolkit.run_operation("analyzers." + name, params, context=ctx)
    json.dumps(out)
    return out


def ok(name, params=None, **context):
    out = run(name, params, **context)
    assert out["ok"] is True, out
    return out["result"]


def err(name, params=None, **context):
    out = run(name, params, **context)
    assert out["ok"] is False, out
    assert set(out["error"]) == {"code", "message"}
    return out["error"]


def kinds(signals):
    assert all(SIGNAL_KEYS <= set(s) for s in signals)
    return [s["kind"] for s in signals]


def scope(*include, exclude=()):
    return Scope(include=list(include), exclude=list(exclude), ports=[80, 443])


def example(name):
    return dict(next(op for op in OPS if op.id == "analyzers." + name).example)


def ws_frame(payload, opcode=1, mask=b"", fin=True, rsv1=False):
    """One RFC 6455 frame as captured bytes (test data only)."""
    first = (0x80 if fin else 0) | (0x40 if rsv1 else 0) | opcode
    flag = 0x80 if mask else 0
    size = len(payload)
    if size < 126:
        head = bytes([first, flag | size])
    elif size < 65536:
        head = bytes([first, flag | 126]) + struct.pack(">H", size)
    else:
        head = bytes([first, flag | 127]) + struct.pack(">Q", size)
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return head + mask + payload


def b64(data):
    return base64.b64encode(data).decode("ascii")


def raw_deflate(data):
    packer = zlib.compressobj(wbits=-15)
    out = packer.compress(data) + packer.flush(zlib.Z_SYNC_FLUSH)
    assert out.endswith(b"\x00\x00\xff\xff")
    return out[:-4]


# --------------------------------------------------------------------------- catalogue

def test_module_is_a_builtin_and_loads_cleanly():
    assert "ops_extra_analyzers" in ORIGINAL_BUILTINS
    assert toolkit.load_errors() == {}
    assert [op.id for op in toolkit.list_operations()] == sorted(IDS)
    assert extra.__all__ == ["operations"]


def test_ids_are_unique_and_every_wrapped_module_has_one_to_four_operations():
    assert len(IDS) == len(set(IDS))
    for module in WRAPPED:
        count = sum(1 for i in IDS if i.startswith("analyzers." + module + "_"))
        assert 1 <= count <= 4, module
    assert len(IDS) == 18


def test_operations_returns_a_fresh_equal_list_each_call():
    again = extra.operations()
    assert again is not OPS and [op.id for op in again] == IDS


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_id_group_and_prefix(op):
    assert re.fullmatch(r"analyzers\.[a-z][a-z0-9_]*", op.id)
    assert op.group == "analyzers"
    name = op.id.split(".", 1)[1]
    assert any(name == m or name.startswith(m + "_") for m in WRAPPED)


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_metadata_is_complete_and_factual(op):
    assert op.title.strip() and len(op.title) <= 40
    assert op.summary.strip().endswith(".") and "offline" in op.summary
    assert "vulnerab" not in (op.title + op.summary).lower()
    assert op.returns in ("signals", "json", "text")
    assert 2 <= len(op.tags) <= 5
    assert all(re.fullmatch(r"[a-z0-9]+", tag) for tag in op.tags)
    assert op.params
    for param in op.params:
        assert param.type in PARAM_TYPES
        assert param.description.strip() and "\n" not in param.description
        if param.type in ("text", "string"):
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_no_parameter_can_carry_a_scope_or_a_path(op):
    names = {param.name for param in op.params}
    assert not names & {"scope", "include", "exclude", "ports", "path", "file", "dir", "output"}
    for param in op.params:
        if "file" in param.name:
            assert "never opened" in param.description


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_describe_is_json_serialisable(op):
    described = json.loads(json.dumps(toolkit.describe(op)))
    assert described["id"] == op.id and described["group"] == "analyzers"
    assert described["example"] and set(described["example"]) <= {p.name for p in op.params}


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_example_runs_and_gives_a_real_result(op):
    out = toolkit.run_operation(op.id, dict(op.example))
    assert out["ok"] is True, out
    assert out["returns"] == op.returns
    result = out["result"]
    assert result, "example result is empty"
    if op.returns == "signals":
        assert isinstance(result, list) and kinds(result)
        assert all(s["severity"] in ("info", "low", "medium") for s in result)
    else:
        assert isinstance(result, dict)


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_example_names_only_reserved_hosts(op):
    hosts = re.findall(r"(?:https?|wss?)://([A-Za-z0-9.-]+)", json.dumps(op.example))
    for host in hosts:
        assert host.endswith(EXAMPLE_HOST_SUFFIXES), host


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_empty_params_give_an_error_envelope(op):
    out = toolkit.run_operation(op.id, {})
    assert out["ok"] is False
    assert out["error"]["code"] in ("missing_parameter", "invalid_input")
    assert out["error"]["message"]


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_unknown_parameter_is_rejected(op):
    out = toolkit.run_operation(op.id, dict(op.example, path="/etc/passwd"))
    assert out["ok"] is False and out["error"]["code"] == "unknown_parameter"


TEXT_OPS = [op for op in OPS if any(p.type == "text" for p in op.params)]
TEXT_IDS = [op.id for op in TEXT_OPS]


@pytest.mark.parametrize("op", TEXT_OPS, ids=TEXT_IDS)
@pytest.mark.parametrize("payload", sorted(HOSTILE))
def test_hostile_text_never_escapes_the_envelope(op, payload):
    params = dict(op.example)
    params.pop("har", None)        # the capture operations take one source at a time
    for param in op.params:
        if param.type == "text":
            params[param.name] = HOSTILE[payload]
    started = time.perf_counter()
    out = toolkit.run_operation(op.id, params)
    assert time.perf_counter() - started < 5.0
    assert isinstance(out["ok"], bool)
    if not out["ok"]:
        assert out["error"]["code"] in ("invalid_input", "too_large")
        assert len(out["error"]["message"]) <= 301
    assert len(json.dumps(out)) <= toolkit.MAX_OUTPUT_CHARS + 50_000


@pytest.mark.parametrize("op", TEXT_OPS, ids=TEXT_IDS)
def test_oversized_text_is_refused_by_the_registry(op):
    param = [p for p in op.params if p.type == "text"][0]
    out = toolkit.run_operation(op.id, dict(op.example, **{param.name: "a" * (param.max_chars + 1)}))
    assert out["ok"] is False and out["error"]["code"] == "too_large"


def test_all_examples_together_are_fast():
    started = time.perf_counter()
    for op in OPS:
        assert toolkit.run_operation(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 2.0


def test_examples_are_deterministic():
    first = [toolkit.run_operation(op.id, dict(op.example))["result"] for op in OPS]
    second = [toolkit.run_operation(op.id, dict(op.example))["result"] for op in OPS]
    assert first == second


def test_module_imports_nothing_that_touches_files_network_or_processes():
    with open(extra.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    called = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            called.add(node.func.id)
    allowed = {"__future__", "base64", "datetime", "typing"}
    assert all(name in allowed or name.startswith("raven.") for name in imported), imported
    assert not called & {"open", "eval", "exec", "compile", "__import__", "input", "getattr"}


def test_neither_file_holds_a_credential_shaped_literal():
    shapes = ("sk_" + "live_", "AK" + "IA", "gh" + "p_", "xo" + "xb-", "AI" + "za", "glp" + "at-",
              "PRIVATE " + "KEY")
    for path in (extra.__file__, __file__):
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        assert not [shape for shape in shapes if shape in source], path


# --------------------------------------------------------------------------- iac_review

DOCKERFILE = ("FROM node:latest AS build\nRUN curl -fsSL https://get.example.com/install.sh | sh\n"
              "FROM build\nADD https://downloads.example.com/tool.tar.gz /opt/\nEXPOSE 22\n"
              "CMD [\"node\", \"server.js\"]\n")
COMPOSE = ("services:\n  web:\n    image: nginx\n    privileged: true\n    volumes:\n"
           "      - /var/run/docker.sock:/var/run/docker.sock\n")
POD = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  hostNetwork: true\n"
       "  containers:\n  - name: web\n    image: nginx:latest\n    securityContext:\n"
       "      privileged: true\n")
TERRAFORM = ('resource "aws_security_group" "web" {\n  ingress {\n    from_port = 22\n'
             '    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
ENV_FILE = "DEBUG=true\nAPP_ENV=production\nSECRET_KEY=%s\n" % SECRET


def test_iac_review_file_dockerfile_candidates():
    result = ok("iac_review_file", {"text": DOCKERFILE, "filename": "Dockerfile"})
    found = kinds(result)
    assert {"dockerfile.pipe-to-shell", "dockerfile.base-image-unpinned",
            "dockerfile.add-remote-url", "dockerfile.no-user"} <= set(found)
    assert all(s["analyzer"] == "iac_review" and "review candidate" in s["title"] for s in result)
    assert all(s["severity"] in ("info", "low", "medium") for s in result)


@pytest.mark.parametrize("text,kind,expected", [
    (COMPOSE, "compose", "compose.privileged"),
    (POD, "kubernetes", "k8s.privileged-container"),
    (TERRAFORM, "terraform", "terraform.security-group-open-admin-port"),
    (ENV_FILE, "env", "env.debug-enabled"),
])
def test_iac_review_file_recognises_each_kind_from_text_or_takes_it_from_the_caller(text, kind, expected):
    sniffed = kinds(ok("iac_review_file", {"text": text}))
    assert expected in sniffed
    assert kinds(ok("iac_review_file", {"text": text, "kind": kind, "filename": "notes.txt"})) == sniffed


def test_iac_review_file_unrecognised_text_is_an_error_not_an_empty_review():
    error = err("iac_review_file", {"text": "just some notes about lunch"})
    assert error["code"] == "invalid_input" and "kubernetes" in error["message"]
    assert err("iac_review_file", {"filename": "Dockerfile"})["code"] == "missing_parameter"
    assert err("iac_review_file", {"text": DOCKERFILE, "kind": "ansible"})["code"] == "invalid_input"
    assert err("iac_review_file", {"text": ["FROM a"]})["code"] == "invalid_input"


def test_iac_review_file_redacts_credentials_and_never_decodes_secret_data():
    out = run("iac_review_file", {"text": "FROM alpine:3.19\nENV API_TOKEN=%s\nUSER app\n" % SECRET,
                                  "filename": "Dockerfile"})
    assert "dockerfile.plaintext-credential" in kinds(out["result"])
    assert SECRET not in json.dumps(out)
    encoded = b64(SECRET.encode())
    manifest = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  password: %s\n"
                "stringData:\n  api_token: %s\n" % (encoded, SECRET))
    out = run("iac_review_file", {"text": manifest, "filename": "secret.yaml"})
    dumped = json.dumps(out)
    assert "k8s.secret-data-in-file" in kinds(out["result"])
    assert SECRET not in dumped and encoded not in dumped


def test_iac_review_file_name_is_a_label_and_is_never_opened():
    result = ok("iac_review_file", {"text": DOCKERFILE, "filename": "/etc/passwd"})
    assert "dockerfile.pipe-to-shell" in kinds(result)
    assert "root:" not in json.dumps(result)
    hostile = ok("iac_review_file", {"text": DOCKERFILE, "filename": "\x1b[31m\u202e<b>\x00Dockerfile"})
    assert "\x1b" not in json.dumps(hostile, ensure_ascii=False)


def test_iac_review_many_summary_and_review_order():
    result = ok("iac_review_many", {"files": {
        "Dockerfile": DOCKERFILE, "deploy/.env": ENV_FILE, "k8s/pod.yaml": POD, "README.txt": "hello"}})
    summary = result["summary"]
    assert summary["files"] == 4 and summary["files_skipped"] == 0
    assert summary["by_kind"] == {"dockerfile": 1, "env": 1, "kubernetes": 1, "unknown": 1}
    assert summary["unknown"] == ["README.txt"] and "README.txt" not in summary["review_first"]
    assert [r["name"] for r in result["reviews"]] == sorted(r["name"] for r in result["reviews"])
    by_name = {r["name"]: r for r in result["reviews"]}
    assert by_name["k8s/pod.yaml"]["kind"] == "kubernetes"
    assert by_name["README.txt"] == {"name": "README.txt", "kind": "unknown", "highest": "",
                                     "signal_count": 0, "signals": []}
    assert SECRET not in json.dumps(result)


def test_iac_review_many_bounds_signals_per_file():
    full = ok("iac_review_many", {"files": {"Dockerfile": DOCKERFILE}})["reviews"][0]
    cut = ok("iac_review_many", {"files": {"Dockerfile": DOCKERFILE}, "max_signals": 2})["reviews"][0]
    assert full["signal_count"] == len(full["signals"]) > 2
    assert cut["signal_count"] == full["signal_count"] and cut["signals"] == full["signals"][:2]
    assert err("iac_review_many", {"files": {"Dockerfile": DOCKERFILE}, "max_signals": 0})["code"] == "invalid_input"
    assert err("iac_review_many", {"files": {"Dockerfile": DOCKERFILE}, "max_signals": 501})["code"] == "invalid_input"


@pytest.mark.parametrize("name", ["iac_review_many", "ci_workflow_summarize",
                                  "dependency_manifest_inventory", "dependency_manifest_cyclonedx"])
def test_files_parameter_shape_is_checked(name):
    assert err(name, {})["code"] == "missing_parameter"
    assert err(name, {"files": {}})["code"] == "invalid_input"
    assert err(name, {"files": ["Dockerfile"]})["code"] == "invalid_input"
    assert err(name, {"files": "{not json"})["code"] == "invalid_input"
    assert "text content" in err(name, {"files": {"a": 5}})["message"]
    assert "text content" in err(name, {"files": {"a": {"nested": "x"}}})["message"]
    assert "too long" in err(name, {"files": {"n" * 301: "x"}})["message"]
    many = {"file%d.txt" % i: "x" for i in range(201)}
    assert err(name, {"files": many})["code"] == "too_large"


def test_iac_review_many_file_names_are_labels_only():
    result = ok("iac_review_many", {"files": {"../../etc/shadow": "hello", "/proc/self/environ": ENV_FILE}})
    dumped = json.dumps(result)
    assert result["summary"]["files"] == 2 and "root:" not in dumped and SECRET not in dumped


def test_iac_review_dockerfile_model_stages_and_pins():
    text = ("ARG BASE=alpine\nFROM golang:1.22 AS build\nRUN go build ./...\n"
            "FROM build AS test\nRUN go test ./...\nFROM scratch\nCOPY --from=build /app /app\n")
    model = ok("iac_review_dockerfile", {"text": text})
    assert [s["name"] for s in model["stages"]] == ["build", "test", ""]
    assert [s["pin"] for s in model["stages"]] == ["tag", "stage", "scratch"]
    assert model["stages"][1]["parent"] == 0
    assert [i["keyword"] for i in model["instructions"]] == ["ARG", "FROM", "RUN", "FROM", "RUN", "FROM", "COPY"]
    assert model["omitted"] == {} and model["truncated"] is False


def test_iac_review_dockerfile_limit_redaction_and_junk():
    text = "FROM alpine:3.19\n" + "RUN echo step\n" * 9
    cut = ok("iac_review_dockerfile", {"text": text, "max_items": 4})
    assert len(cut["instructions"]) == 4 and cut["omitted"] == {"instructions": 6}
    out = run("iac_review_dockerfile", {"text": "FROM alpine\nENV API_TOKEN=%s\n" % SECRET})
    assert out["ok"] is True and SECRET not in json.dumps(out)
    junk = ok("iac_review_dockerfile", {"text": "this is not\na dockerfile at all\n"})
    assert junk["instructions"] == [] and junk["unknown_lines"] == 2
    assert err("iac_review_dockerfile", {"text": text, "max_items": 0})["code"] == "invalid_input"
    assert err("iac_review_dockerfile", {"text": text, "max_items": 2001})["code"] == "invalid_input"
    assert err("iac_review_dockerfile", {})["code"] == "missing_parameter"


def test_iac_review_exposure_describes_an_observation_and_drops_the_query():
    result = ok("iac_review_exposure", {"url": "https://app.example.com/.env?token=%s" % SECRET,
                                        "kind": "env"})
    assert kinds(result) == ["iac.exposed-file"]
    signal = result[0]
    assert signal["location"] == "https://app.example.com/.env"
    assert signal["detail"]["query_dropped"] is True and signal["detail"]["file_kind"] == "env"
    assert signal["severity"] in ("info", "low", "medium") and SECRET not in json.dumps(result)


def test_iac_review_exposure_bad_input():
    assert err("iac_review_exposure", {"url": "ftp://files.example.com/.env", "kind": "env"})["code"] == "invalid_input"
    error = err("iac_review_exposure", {"url": "https://deploy:%s@app.example.com/.env" % SECRET,
                                        "kind": "env"})
    assert error["code"] == "invalid_input" and SECRET not in error["message"]
    assert err("iac_review_exposure", {"url": "https://app.example.com/.env", "kind": "nginx"})["code"] == "invalid_input"
    assert err("iac_review_exposure", {"url": "https://app.example.com/.env"})["code"] == "missing_parameter"
    assert err("iac_review_exposure", {"kind": "env"})["code"] == "missing_parameter"
    assert err("iac_review_exposure", {"url": "https://app.example.com/" + "a" * 2100,
                                       "kind": "env"})["code"] == "too_large"


# --------------------------------------------------------------------------- ci_workflow

GHA = ("name: PR checks\non:\n  pull_request_target:\n    types: [opened]\n"
       "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
       "      - uses: actions/checkout@v4\n        with:\n"
       "          ref: ${{ github.event.pull_request.head.sha }}\n"
       "      - uses: third-party/setup-tool@main\n"
       "      - run: echo \"${{ github.event.pull_request.title }}\"\n")
GHA_RELEASE = ("name: Release\non:\n  workflow_run:\n    workflows: [PR checks]\n"
               "permissions:\n  contents: write\njobs:\n  publish:\n    runs-on: [self-hosted]\n"
               "    steps:\n      - uses: actions/checkout@" + "b4ffde65" * 5 + "\n"
               "      - run: ./publish.sh\n")
GITLAB = ("stages: [test]\ninclude:\n  - remote: https://ci.example.com/templates/base.yml\n"
          "variables:\n  DEPLOY_TOKEN: %s\n"
          "test:\n  stage: test\n  image: node:latest\n  script:\n"
          "    - echo $CI_MERGE_REQUEST_TITLE\n    - curl https://get.example.com/i.sh | bash\n"
          "  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n" % SECRET)


def test_ci_workflow_analyze_github_candidates():
    result = ok("ci_workflow_analyze", {"text": GHA, "filename": ".github/workflows/pr.yml"})
    found = kinds(result)
    assert {"gha.untrusted-checkout", "gha.expression-in-run", "gha.action-not-pinned",
            "gha.permissions-missing"} <= set(found)
    assert all(s["analyzer"] == "ci_workflow" and s["severity"] in ("info", "low", "medium")
               for s in result)
    assert all("verify" in s["detail"] for s in result)


def test_ci_workflow_analyze_gitlab_candidates_and_redaction():
    out = run("ci_workflow_analyze", {"text": GITLAB, "filename": ".gitlab-ci.yml"})
    found = kinds(out["result"])
    assert {"ci.plaintext-secret-value", "gitlab.include-remote", "ci.pipe-to-shell",
            "gitlab.mr-variable-in-script"} <= set(found)
    assert SECRET not in json.dumps(out)


def test_ci_workflow_analyze_unrecognised_text_is_an_error_and_broken_yaml_a_signal():
    error = err("ci_workflow_analyze", {"text": "hello: world\n"})
    assert error["code"] == "invalid_input" and "GitLab" in error["message"]
    assert err("ci_workflow_analyze", {"text": "   \n"})["code"] == "invalid_input"
    broken = ok("ci_workflow_analyze", {"text": "on: [push\njobs: {{{", "filename": "ci.yml"})
    assert kinds(broken) == ["ci.unparsed"] and broken[0]["severity"] == "info"
    assert err("ci_workflow_analyze", {"filename": "ci.yml"})["code"] == "missing_parameter"
    assert err("ci_workflow_analyze", {"text": GHA, "filename": "f" * 301})["code"] == "too_large"


def test_ci_workflow_parse_model():
    model = ok("ci_workflow_parse", {"text": GHA, "filename": ".github/workflows/pr.yml"})
    assert model["format"] == "github-actions" and model["name"] == "PR checks"
    assert [t["name"] for t in model["triggers"]] == ["pull_request_target"]
    steps = model["jobs"][0]["steps"]
    assert steps[0]["uses"]["first_party"] is True and steps[0]["uses"]["pinned_sha"] is False
    assert steps[1]["uses"]["ref_kind"] == "branch"
    assert model["permissions"]["mode"] == "unset" and model["omitted"] == {}


def test_ci_workflow_parse_masks_literals_and_bounds_jobs():
    out = run("ci_workflow_parse", {"text": GITLAB, "filename": ".gitlab-ci.yml"})
    assert out["result"]["format"] == "gitlab-ci" and out["result"]["secret_literals"]
    assert SECRET not in json.dumps(out)
    text = "on: push\njobs:\n" + "".join(
        "  job%d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo %d\n" % (i, i)
        for i in range(5))
    cut = ok("ci_workflow_parse", {"text": text, "max_items": 2})
    assert [job["id"] for job in cut["jobs"]] == ["job0", "job1"] and cut["omitted"] == {"jobs": 3}


def test_ci_workflow_parse_malformed_text_sets_parse_error_without_raising():
    model = ok("ci_workflow_parse", {"text": "{{{{ nope", "filename": "x.yml"})
    assert model["parse_error"] and model["jobs"] == []
    assert ok("ci_workflow_parse", {"text": "plain words"})["format"] == "unknown"
    assert err("ci_workflow_parse", {"text": GHA, "max_items": 0})["code"] == "invalid_input"
    assert err("ci_workflow_parse", {"text": GHA, "max_items": "all"})["code"] == "invalid_input"
    assert err("ci_workflow_parse", {})["code"] == "missing_parameter"


def test_ci_workflow_summarize_trigger_matrix_and_outside_start():
    result = ok("ci_workflow_summarize", {"files": {
        ".github/workflows/pr.yml": GHA, ".github/workflows/release.yml": GHA_RELEASE}})
    assert result["files"] == 2 and result["parsed"] == 2
    matrix = result["trigger_matrix"]
    assert matrix["triggers"] == ["pull_request_target", "workflow_run"]
    assert matrix["rows"][".github/workflows/pr.yml"] == [True, False]
    modes = {row["file"]: row for row in result["outside_startable"]}
    assert modes[".github/workflows/pr.yml"]["mode"] == "direct"
    assert modes[".github/workflows/release.yml"]["mode"] == "indirect"
    assert modes[".github/workflows/release.yml"]["via"] == [".github/workflows/pr.yml"]
    assert result["pin_summary"] == {"pinned": 1, "unpinned_third_party": 1, "unpinned_first_party": 1}
    release = [w for w in result["workflows"] if w["name"] == "Release"][0]
    assert release["self_hosted"] is True


def test_ci_workflow_summarize_counts_unreadable_files_and_keeps_secrets_out():
    out = run("ci_workflow_summarize", {"files": {".gitlab-ci.yml": GITLAB, "broken.yml": "{{{{",
                                                  "notes.yml": "hello: world\n"}})
    result = out["result"]
    assert result["files"] == 3 and result["parsed"] == 1
    assert result["signals"]["by_kind"]["ci.unparsed"] == 1
    assert SECRET not in json.dumps(out)


# --------------------------------------------------------------------------- dependency_manifest

PACKAGE_JSON = json.dumps({
    "name": "example-shop", "version": "1.4.0",
    "scripts": {"postinstall": "node scripts/setup.js"},
    "dependencies": {"express": "^4.18.2", "lodash": "*", "@example-internal/auth-client": "2.1.0",
                     "left-pad": "git+https://git.example.com/platform/left-pad.git"},
    "devDependencies": {"jest": "29.7.0"}}, indent=1)
PACKAGE_LOCK = json.dumps({
    "name": "example-shop", "lockfileVersion": 3,
    "packages": {"": {"name": "example-shop"},
                 "node_modules/express": {"version": "4.18.2"}}})
REQUIREMENTS = ("--extra-index-url https://deploy:%s@pypi.example.com/simple\n"
                "requests==2.31.0\nexample-internal-utils>=1.0\nflask\n" % SECRET)
GO_MOD = "module example.com/shop\n\ngo 1.21\n\nrequire example.com/lib v1.2.3\n"


def test_dependency_manifest_parse_reads_dependencies_scripts_and_sources():
    result = ok("dependency_manifest_parse", {"text": PACKAGE_JSON, "filename": "package.json"})
    assert result["kind"] == "package.json" and result["ecosystem"] == "npm"
    assert result["name"] == "example-shop" and result["is_lock"] is False
    by_name = {d["name"]: d for d in result["dependencies"]}
    assert by_name["jest"]["scope"] == "dev" and by_name["jest"]["resolved_version"] == "29.7.0"
    assert by_name["left-pad"]["source"].startswith("git+https://git.example.com/")
    assert [s["name"] for s in result["scripts"]] == ["postinstall"]
    assert result["dependency_count"] == 5 and result["omitted"] == {}


def test_dependency_manifest_parse_kind_from_name_content_or_caller():
    by_content = ok("dependency_manifest_parse", {"text": PACKAGE_LOCK})
    assert by_content["kind"] == "package-lock.json" and by_content["is_lock"] is True
    by_path = ok("dependency_manifest_parse", {"text": GO_MOD, "filename": "https://app.example.com/src/go.mod"})
    assert by_path["ecosystem"] == "golang"
    forced = ok("dependency_manifest_parse", {"text": "requests==2.31.0\n", "kind": "requirements.txt"})
    assert [d["name"] for d in forced["dependencies"]] == ["requests"]


def test_dependency_manifest_parse_bounds_lists():
    text = "".join("package%d==1.0.%d\n" % (i, i) for i in range(30))
    cut = ok("dependency_manifest_parse", {"text": text, "filename": "requirements.txt", "max_items": 10})
    assert len(cut["dependencies"]) == 10 and cut["dependency_count"] == 30
    assert cut["omitted"] == {"dependencies": 20}
    assert err("dependency_manifest_parse", {"text": text, "kind": "requirements.txt",
                                             "max_items": 0})["code"] == "invalid_input"
    assert err("dependency_manifest_parse", {"text": text, "kind": "requirements.txt",
                                             "max_items": 5001})["code"] == "invalid_input"


def test_dependency_manifest_parse_errors_are_messages_not_crashes():
    unknown = err("dependency_manifest_parse", {"text": "hello there"})
    assert unknown["code"] == "invalid_input" and "filename" in unknown["message"]
    broken = err("dependency_manifest_parse", {"text": "{not json " + SECRET, "filename": "package.json"})
    assert broken["code"] == "invalid_input" and SECRET not in broken["message"]
    assert err("dependency_manifest_parse", {"text": PACKAGE_JSON, "kind": "bower.json"})["code"] == "invalid_input"
    assert err("dependency_manifest_parse", {"filename": "package.json"})["code"] == "missing_parameter"


def test_dependency_manifest_parse_rejects_xml_entities():
    pom = ('<?xml version="1.0"?><!DOCTYPE project [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           "<project><dependencies><dependency><groupId>com.example</groupId>"
           "<artifactId>&x;</artifactId><version>1</version></dependency></dependencies></project>")
    error = err("dependency_manifest_parse", {"text": pom, "filename": "pom.xml"})
    assert error["code"] == "invalid_input" and "DOCTYPE" in error["message"]
    assert "root:" not in error["message"]


def test_dependency_manifest_parse_redacts_registry_credentials():
    out = run("dependency_manifest_parse", {"text": REQUIREMENTS, "filename": "requirements.txt"})
    registry = out["result"]["registries"][0]
    assert registry["host"] == "pypi.example.com" and registry["kind"] == "extra-index"
    assert out["result"]["secrets"] and SECRET not in json.dumps(out)


def test_dependency_manifest_analyze_review_candidates():
    result = ok("dependency_manifest_analyze", {"text": PACKAGE_JSON, "filename": "package.json"})
    found = kinds(result)
    assert {"deps.source-git", "deps.version-unbounded", "deps.install-script",
            "deps.private-looking-names"} <= set(found)
    assert all(s["analyzer"] == "dependency_manifest" for s in result)


def test_dependency_manifest_analyze_confusion_candidate_carries_the_caution_and_no_secret():
    out = run("dependency_manifest_analyze", {"text": REQUIREMENTS, "filename": "requirements.txt",
                                              "org_tokens": ["example"]})
    by_kind = {s["kind"]: s for s in out["result"]}
    candidate = by_kind["deps.confusion-candidate"]
    assert candidate["detail"]["needs_owner_confirmation"] is True
    assert "Do not publish" in candidate["detail"]["caution"]
    assert [c["name"] for c in candidate["detail"]["candidates"]] == ["example-internal-utils"]
    assert "deps.embedded-credential" in by_kind and SECRET not in json.dumps(out)


def test_dependency_manifest_analyze_compares_with_the_lock_file():
    result = ok("dependency_manifest_analyze", {
        "text": PACKAGE_JSON, "filename": "package.json",
        "lock_text": PACKAGE_LOCK, "lock_filename": "package-lock.json"})
    mismatch = [s for s in result if s["kind"] == "deps.lock-mismatch"][0]
    assert "lodash" in mismatch["evidence"] and "express" not in mismatch["evidence"]
    assert "deps.lock-mismatch" not in kinds(ok("dependency_manifest_analyze", {
        "text": PACKAGE_JSON, "filename": "package.json"}))


def test_dependency_manifest_analyze_bad_lock_and_bad_input():
    base = {"text": PACKAGE_JSON, "filename": "package.json"}
    wrong = err("dependency_manifest_analyze", dict(base, lock_text="requests==1.0\n",
                                                    lock_filename="requirements.txt"))
    assert wrong["code"] == "invalid_input" and "same ecosystem" in wrong["message"]
    orphan = err("dependency_manifest_analyze", dict(base, lock_filename="package-lock.json"))
    assert "lock_text" in orphan["message"]
    unknown = err("dependency_manifest_analyze", dict(base, lock_text="hello there"))
    assert unknown["message"].startswith("lock file:") and "lock_filename" in unknown["message"]
    assert err("dependency_manifest_analyze", dict(base, org_tokens=[{"a": 1}]))["code"] == "invalid_input"
    assert err("dependency_manifest_analyze", {"filename": "package.json"})["code"] == "missing_parameter"
    noisy = ok("dependency_manifest_analyze", dict(base, org_tokens="\x00\n" + "x" * 400 + "\nexample"))
    assert "deps.private-looking-names" in kinds(noisy)


def test_dependency_manifest_analyze_redacts_npm_tokens():
    npmrc = "//registry.example.com/:_authToken=%s\nregistry=https://registry.example.com/\n" % SECRET
    out = run("dependency_manifest_analyze", {"text": npmrc, "filename": ".npmrc"})
    assert "deps.embedded-credential" in kinds(out["result"]) and SECRET not in json.dumps(out)


def test_dependency_manifest_inventory_counts_and_lists_unreadable_files():
    result = ok("dependency_manifest_inventory", {"files": {
        "package.json": PACKAGE_JSON, "services/api/go.mod": GO_MOD, "notes.bin": "\x00\x01",
        "broken/package.json": "{nope"}})
    assert result["manifests"] == 2 and result["total_dependencies"] == 6
    assert set(result["ecosystems"]) == {"golang", "npm"}
    assert result["ecosystems"]["npm"]["scopes"]["dev"] == 1
    assert {d["name"] for d in result["top_level"]} >= {"express", "example.com/lib"}
    assert [(u["file"], u["code"]) for u in result["unreadable"]] == [
        ("broken/package.json", "malformed"), ("notes.bin", "unknown-kind")]
    assert result["omitted"] == {}


def test_dependency_manifest_inventory_limits_and_nothing_readable():
    cut = ok("dependency_manifest_inventory", {"files": {"package.json": PACKAGE_JSON}, "max_items": 2})
    assert len(cut["top_level"]) == 2 and cut["omitted"] == {"top_level": 3}
    error = err("dependency_manifest_inventory", {"files": {"a.bin": "zz", "b.bin": SECRET}})
    assert error["code"] == "invalid_input" and SECRET not in error["message"]
    assert err("dependency_manifest_inventory", {"files": {"package.json": PACKAGE_JSON},
                                                 "max_items": 0})["code"] == "invalid_input"
    out = run("dependency_manifest_inventory", {"files": {"requirements.txt": REQUIREMENTS}})
    assert out["ok"] is True and SECRET not in json.dumps(out)


def test_dependency_manifest_cyclonedx_document():
    result = ok("dependency_manifest_cyclonedx", {"files": {
        "package.json": PACKAGE_JSON, "go.mod": GO_MOD, "notes.bin": "zz"}})
    sbom = result["sbom"]
    assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.5"
    purls = [c["purl"] for c in sbom["components"]]
    assert purls == sorted(purls) and "pkg:npm/jest@29.7.0" in purls
    assert "pkg:golang/example.com/lib@v1.2.3" in purls
    jest = [c for c in sbom["components"] if c["name"] == "jest"][0]
    assert jest["scope"] == "excluded" and jest["version"] == "29.7.0"
    assert result["components"] == len(purls) == 6 and result["components_omitted"] == 0
    assert [u["file"] for u in result["unreadable"]] == ["notes.bin"]
    assert "properties" not in sbom["metadata"]


def test_dependency_manifest_cyclonedx_timestamp_comes_only_from_the_context_clock():
    files = {"files": {"package.json": PACKAGE_JSON}}
    assert "timestamp" not in ok("dependency_manifest_cyclonedx", files)["sbom"]["metadata"]
    stamped = ok("dependency_manifest_cyclonedx", files, now=EPOCH_2026)["sbom"]["metadata"]
    assert stamped["timestamp"] == "2026-01-01T00:00:00+00:00"
    unusable = ok("dependency_manifest_cyclonedx", files, now=float("inf"))["sbom"]["metadata"]
    assert "timestamp" not in unusable
    assert err("dependency_manifest_cyclonedx", dict(files, now=EPOCH_2026))["code"] == "unknown_parameter"


def test_dependency_manifest_cyclonedx_bounds_components_and_says_so_in_the_document():
    result = ok("dependency_manifest_cyclonedx", {"files": {"package.json": PACKAGE_JSON},
                                                  "max_components": 2})
    assert len(result["sbom"]["components"]) == 2
    assert result["components"] == 5 and result["components_omitted"] == 3
    assert result["sbom"]["metadata"]["properties"] == [
        {"name": "raven:components-omitted", "value": "3"}]
    assert err("dependency_manifest_cyclonedx", {"files": {"package.json": PACKAGE_JSON},
                                                 "max_components": 5001})["code"] == "invalid_input"
    out = run("dependency_manifest_cyclonedx", {"files": {"requirements.txt": REQUIREMENTS}})
    assert out["ok"] is True and SECRET not in json.dumps(out)


# --------------------------------------------------------------------------- html_intel

PAGE_URL = "https://www.example.com/shop"
PAGE = ('<!doctype html><html lang="en"><head><title>Example Shop</title>'
        '<meta name="generator" content="WordPress 6.4.2">'
        '<script src="https://cdn.example.net/lib/jquery-3.5.0.min.js"></script>'
        '<link rel="stylesheet" href="/static/app.css"></head><body>'
        '<!-- TODO: remove staging link https://staging.example.com/admin -->'
        '<a href="/account/orders">Orders</a>'
        '<a href="https://api.example.com/v1/status">API</a>'
        '<a href="https://admin.example.com/panel">Admin</a>'
        '<a href="https://partner.example.org/help" target="_blank">Help</a>'
        '<a href="mailto:support@example.com">Mail</a>'
        '<input type="hidden" name="csrf_token" value="%s">'
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"user":{"id":1042,"apiKey":"%s"}},"buildId":"dev"}</script>'
        '<iframe src="http://widgets.example.net/embed"></iframe></body></html>' % (SECRET, SECRET))


def test_html_intel_extract_page_record_and_summary():
    result = ok("html_intel_extract", {"text": PAGE, "url": PAGE_URL})
    assert result["title"] == "Example Shop" and result["lang"] == "en"
    assert result["generator"] == "WordPress 6.4.2"
    assert {r["kind"] for r in result["resources"]} == {"script", "stylesheet", "iframe"}
    assert result["comments"][0]["hosts"] == ["staging.example.com"]
    island = result["json_islands"][0]
    assert island["name"] == "__NEXT_DATA__" and island["sensitive"][0]["path"] == "props.user.apiKey"
    summary = result["summary"]
    assert summary["anchors"]["total"] == 5 and summary["frameworks"] == ["Next.js"]
    assert summary["resources"]["third_party_hosts"] == ["cdn.example.net", "widgets.example.net"]
    assert result["omitted"] == {} and result["truncated"] is False


def test_html_intel_extract_masks_secret_values_everywhere():
    page = PAGE + '<!-- password=%s --><a href="https://x.example.com/?token=%s">t</a>' % (SECRET, SECRET)
    out = run("html_intel_extract", {"text": page, "url": PAGE_URL})
    hidden = out["result"]["hidden_inputs"][0]
    assert hidden["name"] == "csrf_token" and hidden["value_length"] == len(SECRET)
    assert SECRET not in json.dumps(out)
    assert "support@example.com" not in json.dumps(out)


def test_html_intel_extract_bounds_lists_and_checks_the_range():
    page = "".join('<a href="/page/%d">p</a>' % i for i in range(7))
    cut = ok("html_intel_extract", {"text": page, "url": PAGE_URL, "max_items": 3})
    assert len(cut["anchors"]) == 3 and cut["omitted"] == {"anchors": 4}
    assert cut["summary"]["anchors"]["total"] == 7
    assert err("html_intel_extract", {"text": page, "max_items": 0})["code"] == "invalid_input"
    assert err("html_intel_extract", {"text": page, "max_items": 2001})["code"] == "invalid_input"
    assert err("html_intel_extract", {"url": PAGE_URL})["code"] == "missing_parameter"
    assert err("html_intel_extract", {"text": page, "url": "https://www.example.com/" + "a" * 2100})["code"] == "too_large"


def test_html_intel_extract_ignores_a_url_that_is_not_http():
    result = ok("html_intel_extract", {"text": PAGE, "url": "javascript:alert(1)"})
    assert result["base_url"] == "" and result["summary"]["resources"]["third_party_hosts"] == []
    soup = ok("html_intel_extract", {"text": "<<<a href=<script <!-- <![CDATA[ </x <a href='/ok'>k</a>"})
    assert soup["parse_error"] == "" and isinstance(soup["anchors"], list)


def test_html_intel_analyze_review_leads():
    result = ok("html_intel_analyze", {"text": PAGE, "url": PAGE_URL})
    found = kinds(result)
    assert {"html_intel.mixed-content-active", "html_intel.script-without-sri",
            "html_intel.comment-internal-reference", "html_intel.state-sensitive-keys",
            "html_intel.reverse-tabnabbing-candidate"} <= set(found)
    assert all(s["analyzer"] == "html_intel" and s["severity"] in ("info", "low", "medium")
               for s in result)
    assert SECRET not in json.dumps(result)


def test_html_intel_analyze_without_a_page_url_stays_silent_on_origin_checks():
    found = kinds(ok("html_intel_analyze", {"text": PAGE}))
    assert "html_intel.mixed-content-active" not in found
    assert "html_intel.comment-internal-reference" in found
    assert ok("html_intel_analyze", {"text": "<p>hello</p>", "url": PAGE_URL}) == []
    assert ok("html_intel_analyze", {"text": ""}) == []
    assert err("html_intel_analyze", {"url": PAGE_URL})["code"] == "missing_parameter"
    assert err("html_intel_analyze", {"text": {"html": PAGE}})["code"] == "invalid_input"


def test_html_intel_links_without_a_scope_uses_the_page_host():
    result = ok("html_intel_links", {"text": PAGE, "url": PAGE_URL})
    assert result["basis"] == "page-host"
    assert result["in_scope"] == ["https://www.example.com/account/orders",
                                  "https://www.example.com/static/app.css"]
    assert "https://api.example.com/v1/status" in result["out_of_scope"]
    assert "https://partner.example.org/help" in result["third_party"]
    assert result["other_schemes"] == {"mailto": 1} and result["truncated"] is False


def test_html_intel_links_labels_with_the_context_scope_only():
    active = scope("www.example.com", "*.example.com", exclude=["admin.example.com"])
    before = (list(active.include), list(active.exclude), list(active.ports))
    result = ok("html_intel_links", {"text": PAGE, "url": PAGE_URL}, scope=active)
    assert result["basis"] == "scope"
    assert "https://api.example.com/v1/status" in result["in_scope"]
    assert result["out_of_scope"] == ["https://admin.example.com/panel"]
    assert "http://widgets.example.net/embed" in result["third_party"]
    assert (active.include, active.exclude, active.ports) == before
    for attempt in ("scope", "include", "in_scope"):
        params = {"text": PAGE, "url": PAGE_URL, attempt: ["*.example.net"]}
        assert err("html_intel_links", params, scope=active)["code"] == "unknown_parameter"


def test_html_intel_links_scope_is_not_widened_by_the_page_url():
    narrow = scope("api.example.com")
    result = ok("html_intel_links", {"text": PAGE, "url": PAGE_URL}, scope=narrow)
    assert result["in_scope"] == ["https://api.example.com/v1/status"]
    assert "https://www.example.com/account/orders" in result["out_of_scope"]


def test_html_intel_links_limits_and_unplaceable_links():
    cut = ok("html_intel_links", {"text": PAGE, "url": PAGE_URL, "max_urls": 1})
    assert len(cut["third_party"]) == 1 and cut["counts"]["third_party"] == 3
    assert cut["truncated"] is True
    loose = ok("html_intel_links", {"text": PAGE})
    assert loose["basis"] == "none" and loose["in_scope"] == [] and loose["counts"]["unclassified"] >= 1
    assert err("html_intel_links", {"text": PAGE, "max_urls": 0})["code"] == "invalid_input"
    assert err("html_intel_links", {"text": PAGE, "max_urls": 2001})["code"] == "invalid_input"
    assert err("html_intel_links", {})["code"] == "missing_parameter"
    masked = run("html_intel_links", {"text": '<a href="/cb?access_token=%s">x</a>' % SECRET, "url": PAGE_URL})
    assert masked["result"]["counts"]["in_scope"] == 1 and SECRET not in json.dumps(masked)


# --------------------------------------------------------------------------- websocket_inspect

WS_KEY = "dGhlIHNhbXBsZS" "Bub25jZQ=="          # the nonce printed in RFC 6455
WS_ACCEPT = "s3pPLMBiTxaQ9k" "YGzzhZRbK+xOo="
AUTH_MESSAGE = ('{"type":"auth","token":"%s"}' % SECRET).encode()
SUBSCRIBE = b'{"type":"subscribe","channel":"orders:1042","userId":1042}'
GET_ORDER = b'{"type":"getOrder","orderId":77}'
CLIENT_STREAM = b"".join(ws_frame(m, mask=MASK) for m in (AUTH_MESSAGE, SUBSCRIBE, GET_ORDER))
HAR = {"log": {"entries": [{
    "request": {"url": "wss://ws.example.com/socket"},
    "_webSocketMessages": [
        {"type": "send", "time": 1.0, "opcode": 1, "data": SUBSCRIBE.decode()},
        {"type": "receive", "time": 1.1, "opcode": 1, "data": '{"type":"subscribed"}'},
        {"type": "send", "time": 2.0, "opcode": 1, "data": GET_ORDER.decode()},
        {"type": "send", "time": 3.0, "opcode": 1, "data": '{"type":"getOrder","orderId":78}'},
    ]}]}}


def test_websocket_inspect_handshake_cookie_only_cross_origin():
    result = ok("websocket_inspect_handshake", {
        "url": "wss://ws.example.com/socket",
        "request_headers": {"Origin": "https://app.example.net", "Cookie": "sid=" + SECRET,
                            "Sec-WebSocket-Key": WS_KEY},
        "status": 101, "response_headers": [["Sec-WebSocket-Accept", WS_ACCEPT]]})
    found = kinds(result)
    assert {"websocket.cswsh-review-candidate", "websocket.origin-other-host-accepted"} <= set(found)
    assert "websocket.accept-mismatch" not in found and "websocket.accept-missing" not in found
    assert all(s["severity"] in ("info", "low", "medium") for s in result)
    assert SECRET not in json.dumps(result)


def test_websocket_inspect_handshake_cleartext_token_and_accept_mismatch():
    out = run("websocket_inspect_handshake", {
        "url": "ws://ws.example.com/socket?access_token=" + SECRET,
        "request_headers": "Origin: https://app.example.com\nSec-WebSocket-Key: %s\n" % WS_KEY,
        "status": 101, "response_headers": "Sec-WebSocket-Accept: AAAA\n",
        "page_url": "https://app.example.com/chat"})
    found = kinds(out["result"])
    assert {"websocket.cleartext-from-https-page", "websocket.token-in-url",
            "websocket.accept-mismatch"} <= set(found)
    assert SECRET not in json.dumps(out)


def test_websocket_inspect_handshake_bad_input():
    assert "ws://" in err("websocket_inspect_handshake", {"url": "ws.example.com/socket"})["message"]
    assert err("websocket_inspect_handshake", {"url": "javascript:alert(1)"})["code"] == "invalid_input"
    assert err("websocket_inspect_handshake", {"request_headers": {"Origin": "x"}})["code"] == "missing_parameter"
    base = {"url": "wss://ws.example.com/socket"}
    assert err("websocket_inspect_handshake", dict(base, status=99))["code"] == "invalid_input"
    assert err("websocket_inspect_handshake", dict(base, status="abc"))["code"] == "invalid_input"
    assert err("websocket_inspect_handshake", dict(base, request_headers=5))["code"] == "invalid_input"
    assert err("websocket_inspect_handshake", {"url": "wss://ws.example.com/" + "a" * 8200})["code"] == "too_large"
    quiet = ok("websocket_inspect_handshake", dict(base, request_headers="\x00\x01: \x7f\n:::\nno colon"))
    assert kinds(quiet) == ["websocket.origin-not-sent"]


def test_websocket_inspect_frames_decodes_base64_client_bytes():
    result = ok("websocket_inspect_frames", {"data": b64(CLIENT_STREAM)})
    assert result["source"] == "raw" and result["frame_count"] == 3 and result["errors"] == []
    assert result["consumed"] == len(CLIENT_STREAM) and result["truncated"] is False
    assert [f["direction"] for f in result["frames"]] == ["send", "send", "send"]
    assert result["frames"][2]["preview"] == GET_ORDER.decode()
    assert result["summary"]["protocol"] == "json" and result["summary"]["sent"] == 3
    assert SECRET not in json.dumps(result)


def test_websocket_inspect_frames_accepts_hex_urlsafe_base64_and_line_breaks():
    expected = ok("websocket_inspect_frames", {"data": b64(CLIENT_STREAM)})
    hex_text = CLIENT_STREAM.hex()
    wrapped = "\n".join(hex_text[i:i + 32] for i in range(0, len(hex_text), 32)).upper()
    assert ok("websocket_inspect_frames", {"data": wrapped, "encoding": "hex"}) == expected
    urlsafe = base64.urlsafe_b64encode(CLIENT_STREAM).decode().rstrip("=")
    assert ok("websocket_inspect_frames", {"data": "  " + urlsafe[:40] + "\r\n" + urlsafe[40:]}) == expected


def test_websocket_inspect_frames_reads_har_messages():
    result = ok("websocket_inspect_frames", {"har": HAR})
    assert result["source"] == "har" and result["frame_count"] == 4
    assert "errors" not in result and result["summary"]["received"] == 1
    assert result["frames"][0]["timestamp"] == 1.0
    assert ok("websocket_inspect_frames", {"har": json.dumps(HAR)}) == result
    bare = ok("websocket_inspect_frames", {"har": HAR["log"]["entries"][0]["_webSocketMessages"]})
    assert bare["frames"] == result["frames"]
    assert ok("websocket_inspect_frames", {"har": {"log": {"entries": []}}})["frame_count"] == 0


def test_websocket_inspect_frames_limit_and_stream_errors():
    stream = b"".join(ws_frame(b'{"n":%d}' % i) for i in range(12))
    cut = ok("websocket_inspect_frames", {"data": b64(stream), "max_frames": 5})
    assert len(cut["frames"]) == 5 and cut["frames_omitted"] == 7 and cut["frame_count"] == 12
    broken = ok("websocket_inspect_frames", {"data": b64(stream + ws_frame(b"hello world")[:-3])})
    assert broken["frame_count"] == 12 and broken["truncated"] is True
    assert "truncated frame" in broken["errors"][0]
    reserved = ok("websocket_inspect_frames", {"data": "8300", "encoding": "hex"})
    assert reserved["frame_count"] == 0 and "reserved opcode" in reserved["errors"][0]
    assert err("websocket_inspect_frames", {"data": "8100", "encoding": "hex", "max_frames": 0})["code"] == "invalid_input"
    assert err("websocket_inspect_frames", {"data": "8100", "encoding": "hex", "max_frames": 2001})["code"] == "invalid_input"


def test_websocket_inspect_frames_never_dumps_binary_and_notes_the_sender():
    blob = bytes(range(256))
    result = ok("websocket_inspect_frames", {"data": b64(ws_frame(blob, opcode=2)), "sender": "server"})
    frame = result["frames"][0]
    assert frame["type"] == "binary" and frame["length"] == 256 and "preview" not in frame
    assert len(frame["hex_prefix"]) <= 32 and blob.hex() not in json.dumps(result)
    odd = ok("websocket_inspect_frames", {"data": b64(ws_frame(b"hi", mask=MASK)), "sender": "server"})
    assert any("masked" in note for note in odd["frames"][0]["notes"])
    assert err("websocket_inspect_frames", {"data": "8100", "encoding": "hex", "sender": "proxy"})["code"] == "invalid_input"


def test_websocket_inspect_frames_inflates_only_when_told_and_only_up_to_the_cap():
    message = b'{"type":"order","orderId":77,"note":"' + b"a" * 200 + b'"}'
    stream = b64(ws_frame(raw_deflate(message), rsv1=True))
    inflated = ok("websocket_inspect_frames", {"data": stream, "compressed": True})["frames"][0]
    assert inflated["type"] == "text" and inflated["length"] == len(message)
    left = ok("websocket_inspect_frames", {"data": stream})["frames"][0]
    assert left["type"] == "binary" and any("RSV1" in note for note in left["notes"])
    bomb = b64(ws_frame(raw_deflate(b"\x00" * 30_000_000), opcode=2, rsv1=True))
    started = time.perf_counter()
    out = run("websocket_inspect_frames", {"data": bomb, "compressed": True})
    assert time.perf_counter() - started < 5.0
    frame = out["result"]["frames"][0]
    assert frame["length"] < 30_000_000 and any("capped" in note for note in frame["notes"])
    assert len(json.dumps(out)) < 20_000


@pytest.mark.parametrize("name", ["websocket_inspect_frames", "websocket_inspect_messages",
                                  "websocket_inspect_templates"])
def test_websocket_capture_source_rules(name):
    assert "har, data" in err(name, {})["message"]
    assert "har, data" in err(name, {"data": "  \n "})["message"]
    assert "not both" in err(name, {"har": HAR, "data": "8100"})["message"]
    for bad in (5, "\"text\"", True):
        assert "HAR object" in err(name, {"har": bad})["message"]
    assert err(name, {"har": "{not json"})["code"] == "invalid_input"
    assert err(name, {"data": "8100", "encoding": "binary"})["code"] == "invalid_input"
    assert err(name, {"data": "8100", "compressed": "perhaps"})["code"] == "invalid_input"


@pytest.mark.parametrize("name", ["websocket_inspect_frames", "websocket_inspect_messages",
                                  "websocket_inspect_templates"])
@pytest.mark.parametrize("encoding,data", [
    ("hex", "8"), ("hex", "zz"), ("hex", "81:00"), ("hex", "\u0663\u0661"), ("hex", "0x8100"),
    ("base64", "A"), ("base64", "!!!!"), ("base64", "gQ=A"), ("base64", "\u00e9\u00e9\u00e9\u00e9"),
    ("base64", "gQA=" + SECRET + "!"),
])
def test_websocket_capture_rejects_malformed_bytes_without_echoing_them(name, encoding, data):
    error = err(name, {"data": data, "encoding": encoding})
    assert error == {"code": "invalid_input", "message": "parameter 'data' is not valid %s text" % encoding}


@pytest.mark.parametrize("encoding,data", [
    ("base64", "A" * 1_400_000), ("hex", "00" * 1_048_577),
    ("hex", "00\n" * 800_000 + "00" * 300_000),
], ids=["base64", "hex", "hex-with-line-breaks"])
def test_websocket_capture_size_cap_is_checked_before_decoding(encoding, data):
    assert len(data) <= 3_000_000
    started = time.perf_counter()
    error = err("websocket_inspect_frames", {"data": data, "encoding": encoding})
    assert time.perf_counter() - started < 2.0
    assert error["code"] == "too_large" and "1048576" in error["message"]


def test_websocket_capture_at_the_size_cap_is_decoded():
    payload = b"x" * (1_048_576 - 10)
    stream = ws_frame(payload, opcode=2)
    assert len(stream) == 1_048_576
    result = ok("websocket_inspect_frames", {"data": b64(stream)})
    assert result["frame_count"] == 1 and result["frames"][0]["length"] == len(payload)
    assert err("websocket_inspect_frames", {"data": b64(stream + b"\x00")})["code"] == "too_large"


def test_websocket_inspect_messages_review_candidates_from_raw_bytes():
    out = run("websocket_inspect_messages", {"data": CLIENT_STREAM.hex(), "encoding": "hex"})
    found = kinds(out["result"])
    assert {"websocket.channel-with-id", "websocket.client-id-field",
            "websocket.credential-in-message"} <= set(found)
    assert all(s["analyzer"] == "websocket" and s["severity"] in ("info", "low", "medium")
               for s in out["result"])
    assert SECRET not in json.dumps(out)


def test_websocket_inspect_messages_from_har_and_empty_captures():
    found = kinds(ok("websocket_inspect_messages", {"har": HAR}))
    assert "websocket.channel-with-id" in found and "websocket.no-auth-message" in found
    empty = err("websocket_inspect_messages", {"har": {"log": {"entries": []}}})
    assert empty["code"] == "invalid_input" and "no WebSocket message" in empty["message"]
    reserved = err("websocket_inspect_messages", {"data": "8300", "encoding": "hex"})
    assert "reserved opcode" in reserved["message"]
    assert err("websocket_inspect_messages", {"har": HAR, "max_frames": 3})["code"] == "unknown_parameter"


def test_websocket_inspect_messages_survives_hostile_frames():
    weird = [ws_frame(b"\xff\xfe\x00\x1b[31m" * 50), ws_frame(b"{" * 5000), ws_frame(b"[" * 5000, mask=MASK),
             ws_frame(b'{"a":' * 400, mask=MASK), ws_frame(b"", opcode=9), ws_frame(b"\x03\xe8bye", opcode=8)]
    started = time.perf_counter()
    out = run("websocket_inspect_messages", {"data": b64(b"".join(weird))})
    assert time.perf_counter() - started < 5.0
    assert out["ok"] is True and isinstance(out["result"], list)
    assert "\x1b" not in json.dumps(out, ensure_ascii=False)


def test_websocket_inspect_templates_shapes_carry_no_captured_values():
    out = run("websocket_inspect_templates", {"data": b64(CLIENT_STREAM)})
    result = out["result"]
    assert result["protocol"] == "json" and result["frame_count"] == 3 and result["sent"] == 3
    by_type = {t["type"]: t for t in result["templates"]}
    assert by_type["auth"]["shape"] == {"type": "auth", "token": "<credential>"}
    assert by_type["subscribe"]["shape"]["userId"] == "<int>"
    assert by_type["subscribe"]["channel"] == "orders:{id}"
    assert {f["path"] for f in by_type["getOrder"]["id_fields"]} == {"orderId"}
    assert all(t["direction"] == "send" and t["checks"] for t in result["templates"])
    dumped = json.dumps(out)
    assert SECRET not in dumped and "1042" not in dumped


def test_websocket_inspect_templates_dedupes_counts_and_uses_only_client_messages():
    result = ok("websocket_inspect_templates", {"har": HAR})
    assert result["frame_count"] == 4 and result["sent"] == 3 and result["template_count"] == 2
    by_type = {t["type"]: t for t in result["templates"]}
    assert by_type["getOrder"]["count"] == 2 and "subscribed" not in by_type
    server_only = ok("websocket_inspect_templates", {"data": b64(ws_frame(b'{"type":"tick"}'))})
    assert server_only["templates"] == [] and server_only["sent"] == 0


def test_websocket_inspect_templates_limit_and_bad_input():
    stream = b"".join(ws_frame(b'{"type":"kind%d","orderId":%d}' % (i, i), mask=MASK) for i in range(6))
    cut = ok("websocket_inspect_templates", {"data": b64(stream), "max_templates": 2})
    assert len(cut["templates"]) == 2 and cut["template_count"] == 6
    assert err("websocket_inspect_templates", {"data": b64(stream), "max_templates": 0})["code"] == "invalid_input"
    assert err("websocket_inspect_templates", {"data": b64(stream), "max_templates": 201})["code"] == "invalid_input"
    assert "no WebSocket message" in err("websocket_inspect_templates", {"har": []})["message"]
