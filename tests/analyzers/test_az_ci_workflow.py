"""Static CI configuration review: GitHub Actions workflows and GitLab CI files."""
import builtins
import importlib.util
import json
import random
import socket
import subprocess
import sys
import time
import types

import pytest

from raven.analyzers import ci_workflow as ci
from raven.analyzers.base import SEVERITIES, Signal
from raven.analyzers.ci_workflow import (
    ANALYZER,
    CHECKS,
    GITLAB_UNTRUSTED_VARIABLES,
    MAX_MODEL_CHARS,
    MAX_SIGNALS,
    MAX_WORKFLOW_CHARS,
    MAX_YAML_DEPTH,
    OUTSIDE_TRIGGERS,
    PRIVILEGED_TRIGGERS,
    UNTRUSTED_CONTEXTS,
    ActionRef,
    Permissions,
    Workflow,
    analyze_workflow,
    parse_workflow,
    summarize_workflows,
)

SHA = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "sha256:" + "ab" * 32

# Fake credentials are assembled from pieces so no file holds a token-shaped literal.
GH_TOKEN = "gh" + "p_" + "aB3dE6gH9j" * 3 + "KLMNOP"
GL_TOKEN = "gl" + "pat-" + "x9Y8w7V6u5T4s3R2q1P0"
AWS_KEY_ID = "AK" + "IA" + "1234567890ABCDEF"
SLACK_TOKEN = "xo" + "xb-" + "1234567890-abcdefghij"
STRIPE_KEY = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0"
GOOGLE_KEY = "AI" + "za" + "Sy0123456789abcdefghijklmnopqrstuvw"
NPM_TOKEN = "np" + "m_" + "a1B2c3D4e5F6" * 3
JWT = ".".join(("ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0",
                "c2lnbmF0dXJlX3ZhbHVl"))
PEM_BODY = "".join(("MIIE", "vQIB", "ADAN")) + "Zm9vYmFy" * 6
PEM_HEAD = "-----BEGIN " + "RSA PRIVATE " + "KEY-----"
PEM_TAIL = "-----END " + "RSA PRIVATE " + "KEY-----"
PASSWORD = "Sup3rS3cretValue!42"

GH_BASIC = """\
name: CI
on:
  push:
    branches: [main, 'release/**']
    paths-ignore: ['docs/**']
  pull_request:
    types: [opened, synchronize]
  schedule:
    - cron: '30 5 * * 1'
  workflow_dispatch:
    inputs:
      level:
        default: info
permissions:
  contents: read
  pull-requests: write
env:
  NODE_VERSION: 20
jobs:
  build:
    name: Build
    runs-on: ubuntu-latest
    needs: [lint]
    environment:
      name: staging
    steps:
      - uses: actions/checkout@v4
      - name: Install
        id: install
        run: |
          npm ci
          npm test
        shell: bash
        env:
          CI: true
      - uses: some-org/some-action@%s
        with:
          flag: on
  lint:
    runs-on: [ubuntu-latest]
    steps:
      - run: echo lint
""" % SHA

GL_BASIC = """\
stages: [build, test]
default:
  image: ruby:3.2
  tags: [docker]
  before_script:
    - bundle install
include:
  - local: /ci/extra.yml
  - template: Security/SAST.gitlab-ci.yml
variables:
  RAILS_ENV: test
workflow:
  name: Main pipeline
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
.base:
  stage: test
  script:
    - bundle exec rake
  variables:
    A: from-base
    B: from-base
unit:
  extends: .base
  variables:
    B: from-unit
  needs:
    - job: compile
    - other
  environment:
    name: review
  only: [merge_requests]
  except:
    refs: [tags]
compile:
  stage: build
  image: alpine:3.19
  script: make
  after_script: [make clean]
  rules:
    - if: $CI_PIPELINE_SOURCE == "push"
      when: always
"""


@pytest.fixture(params=["pyyaml", "fallback"])
def yaml_path(request, monkeypatch):
    """Run a test once with PyYAML and once with the built-in subset reader."""
    if request.param == "fallback":
        monkeypatch.setattr(ci, "_yaml", None)
    elif ci._yaml is None:
        pytest.skip("PyYAML is not installed")
    return request.param


def gh(body, on="pull_request_target", head=""):
    """A GitHub workflow with one job ``j`` whose steps are ``body`` (indented text)."""
    return f"on: {on}\n{head}jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n{body}"


def kinds(signals):
    return [s.kind for s in signals]


def find(signals, kind):
    hits = [s for s in signals if s.kind == kind]
    assert hits, f"{kind} not in {kinds(signals)}"
    return hits[0]


def dump(wf, signals=()):
    """Everything a caller could print or store about one file."""
    return json.dumps(wf.to_dict()) + repr(wf) + json.dumps([s.to_dict() for s in signals])


def model(wf):
    data = wf.to_dict()
    data.pop("parser")
    return data


def best_time(action, limit=2.0):
    """Elapsed seconds; a slow run is measured again and the faster one is kept."""
    start = time.perf_counter()
    action()
    elapsed = time.perf_counter() - start
    if elapsed >= limit:
        start = time.perf_counter()
        action()
        elapsed = min(elapsed, time.perf_counter() - start)
    return elapsed


# --- public surface -----------------------------------------------------------

def test_public_names_exist_and_are_unique():
    assert len(set(ci.__all__)) == len(ci.__all__)
    for name in ci.__all__:
        assert hasattr(ci, name), name
    assert ANALYZER == "ci_workflow"
    assert "pull_request_target" in OUTSIDE_TRIGGERS and "workflow_run" in PRIVILEGED_TRIGGERS
    assert "pull_request" not in PRIVILEGED_TRIGGERS
    assert "github.head_ref" in UNTRUSTED_CONTEXTS
    assert "CI_MERGE_REQUEST_TITLE" in GITLAB_UNTRUSTED_VARIABLES


def test_check_catalogue_is_documented_and_factual():
    assert len(CHECKS) >= 20
    for kind, check in CHECKS.items():
        assert check.kind == kind and kind.split(".")[0] in ("gha", "gitlab", "ci")
        assert check.title.startswith("Review candidate: ")
        lowered = check.title.lower()
        assert "vulnerable" not in lowered and "exploit" not in lowered
        assert check.matches and check.verify and check.false_positives
        assert json.loads(json.dumps(check.to_dict()))["kind"] == kind


def test_module_holds_only_pure_dependencies():
    modules = {value.__name__ for value in vars(ci).values() if isinstance(value, types.ModuleType)}
    assert modules <= {"bisect", "json", "re", "yaml"}


# --- GitHub Actions model -------------------------------------------------------

def test_github_workflow_model(yaml_path):
    wf = parse_workflow(GH_BASIC, filename=".github/workflows/ci.yml")
    assert (wf.format, wf.name, wf.parser, wf.parse_error) == ("github-actions", "CI", yaml_path, "")
    assert wf.trigger_names == ("push", "pull_request", "schedule", "workflow_dispatch")
    filters = {t.name: t.filters for t in wf.triggers}
    assert filters["push"] == {"branches": ("main", "release/**"), "paths-ignore": ("docs/**",)}
    assert filters["pull_request"] == {"types": ("opened", "synchronize")}
    assert filters["schedule"] == {"cron": ("30 5 * * 1",)}
    assert filters["workflow_dispatch"] == {"inputs": ("level",)}
    assert wf.permissions.mode == "map" and wf.permissions.write_scopes == ("pull-requests",)
    assert wf.env == {"NODE_VERSION": "20"}
    assert [job.id for job in wf.jobs] == ["build", "lint"]
    build = wf.jobs[0]
    assert (build.name, build.runs_on, build.needs, build.environment) == (
        "Build", ("ubuntu-latest",), ("lint",), "staging")
    assert not build.permissions.declared and wf.truncated is False


def test_github_step_fields_and_line_numbers(yaml_path):
    wf = parse_workflow(GH_BASIC)
    checkout, install, pinned = wf.jobs[0].steps
    assert checkout.uses.name == "actions/checkout" and checkout.uses.ref == "v4"
    assert (install.id, install.name, install.shell) == ("install", "Install", "bash")
    assert install.run == "npm ci\nnpm test\n" and install.env == {"CI": "true"}
    assert pinned.uses.pinned_sha and pinned.with_args == {"flag": "on"}
    lines = GH_BASIC.split("\n")
    assert checkout.line == lines.index("      - uses: actions/checkout@v4") + 1
    assert install.line == lines.index("      - name: Install") + 1
    assert [step.index for step in wf.jobs[0].steps] == [0, 1, 2]


def test_on_key_stays_a_string_key(yaml_path):
    wf = parse_workflow("on: push\njobs:\n  a:\n    runs-on: x\n    steps: []\n")
    assert wf.format == "github-actions" and wf.trigger_names == ("push",)


@pytest.mark.parametrize("on, expected", [
    ("push", ("push",)),
    ("[push, pull_request]", ("push", "pull_request")),
    ("\n  issue_comment:\n  workflow_run:\n    workflows: [CI]", ("issue_comment", "workflow_run")),
])
def test_trigger_forms(yaml_path, on, expected):
    wf = parse_workflow(f"on: {on}\njobs:\n  a:\n    runs-on: x\n")
    assert wf.trigger_names == expected


@pytest.mark.parametrize("block, declared, mode", [
    ("", False, "unset"),
    ("permissions: read-all\n", True, "read-all"),
    ("permissions: write-all\n", True, "write-all"),
    ("permissions: {}\n", True, "none"),
    ("permissions:\n  contents: write\n", True, "map"),
    ("permissions: everything\n", True, "invalid"),
    ("permissions: [contents]\n", True, "invalid"),
])
def test_permission_modes(yaml_path, block, declared, mode):
    wf = parse_workflow(f"on: push\n{block}jobs:\n  a:\n    runs-on: x\n")
    assert (wf.permissions.declared, wf.permissions.mode) == (declared, mode)


@pytest.mark.parametrize("uses, kind, ref_kind, pinned, first_party", [
    ("actions/checkout@" + SHA, "action", "sha", True, True),
    ("actions/checkout@v4", "action", "tag", False, True),
    ("octo-org/tool@main", "action", "branch", False, False),
    ("octo-org/tool@release/v2", "action", "branch", False, False),
    ("octo-org/tool@1.2.3", "action", "tag", False, False),
    ("octo-org/tool@0123abc", "action", "short-sha", False, False),
    ("octo-org/tool/sub/dir@v1", "action", "tag", False, False),
    ("octo-org/tool", "action", "none", False, False),
    ("octo-org/repo/.github/workflows/build.yml@v1", "reusable-workflow", "tag", False, False),
    ("./.github/actions/local", "local", "none", False, False),
    ("docker://alpine:3.19", "docker", "tag", False, False),
    ("docker://alpine", "docker", "floating", False, False),
    ("docker://ghcr.io/o/i@" + DIGEST, "docker", "digest", True, False),
    ("${{ matrix.action }}", "dynamic", "none", False, False),
    ("not an action", "unknown", "none", False, False),
])
def test_uses_reference_parsing(uses, kind, ref_kind, pinned, first_party):
    wf = parse_workflow(gh(f"      - uses: '{uses}'\n"))
    ref = wf.jobs[0].steps[0].uses
    assert isinstance(ref, ActionRef)
    assert (ref.kind, ref.ref_kind, ref.pinned_sha, ref.first_party) == (
        kind, ref_kind, pinned, first_party)
    assert ref.raw == uses and ref.to_dict()["kind"] == kind


def test_job_level_fields(yaml_path):
    wf = parse_workflow("""\
on: pull_request
jobs:
  call:
    uses: octo-org/repo/.github/workflows/w.yml@v2
    secrets: inherit
    with:
      target: prod
  box:
    runs-on:
      group: large
      labels: [self-hosted, x64]
    if: github.actor != 'dependabot[bot]'
    continue-on-error: true
    container:
      image: node:20
    services:
      db:
        image: postgres:16
    strategy:
      matrix:
        os: [a, b]
    steps:
      - run: echo hi
        continue-on-error: true
""")
    call, box = wf.jobs
    assert call.uses.kind == "reusable-workflow" and call.secrets_inherit
    assert call.with_args == {"target": "prod"} and call.steps == ()
    assert box.runs_on == ("self-hosted", "x64", "group:large")
    assert box.condition == "github.actor != 'dependabot[bot]'"
    assert box.container_image == "node:20" and box.services == {"db": "postgres:16"}
    assert json.loads(box.matrix) == {"os": ["a", "b"]}
    assert box.continue_on_error and box.steps[0].continue_on_error


# --- YAML reading paths ---------------------------------------------------------

def test_both_yaml_paths_build_the_same_model(monkeypatch):
    if ci._yaml is None:
        pytest.skip("PyYAML is not installed")
    for text in (GH_BASIC, GL_BASIC):
        with_pyyaml = parse_workflow(text)
        with monkeypatch.context() as patch:
            patch.setattr(ci, "_yaml", None)
            with_fallback = parse_workflow(text)
        assert (with_pyyaml.parser, with_fallback.parser) == ("pyyaml", "fallback")
        assert model(with_pyyaml) == model(with_fallback)
        assert [s.to_dict() for s in analyze_workflow(with_pyyaml)] == [
            s.to_dict() for s in analyze_workflow(with_fallback)]


def test_module_works_when_pyyaml_cannot_be_imported(monkeypatch):
    name = "raven.analyzers._ci_workflow_without_yaml"
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    monkeypatch.setitem(sys.modules, "yaml", None)      # "import yaml" now raises ImportError
    spec = importlib.util.spec_from_file_location(name, ci.__file__)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    assert module._yaml is None
    wf = module.parse_workflow(GH_BASIC)
    assert wf.parser == "fallback" and wf.trigger_names[0] == "push"
    assert module.analyze_workflow(wf)[0].analyzer == "ci_workflow"


def test_file_pyyaml_rejects_is_retried_with_the_subset_reader():
    if ci._yaml is None:
        pytest.skip("PyYAML is not installed")
    # An unquoted expression inside a flow sequence is not valid YAML, but it is common.
    wf = parse_workflow("on: push\njobs:\n  a:\n    runs-on: [${{ matrix.os }}, linux]\n")
    assert wf.parser == "fallback" and wf.parse_error == ""
    assert wf.jobs[0].runs_on == ("${{ matrix.os }}", "linux")


def test_large_text_skips_pure_python_pyyaml(monkeypatch):
    if ci._yaml is None:
        pytest.skip("PyYAML is not installed")
    monkeypatch.setattr(ci, "_c_loader", lambda: None)
    small = parse_workflow(GH_BASIC)
    big = parse_workflow(GH_BASIC + "# pad\n" * (ci.PYYAML_PURE_LIMIT // 6 + 1))
    assert (small.parser, big.parser) == ("pyyaml", "fallback")
    assert model(small) == model(big)


def test_subset_reader_scalars_and_blocks(yaml_path):
    doc, _ = ci._load_yaml("""\
literal: |
  one
  two

  four
folded: >-
  a
  b
keep: |+
  x

single: 'it''s'
double: "tab\\there \\u0041"
plain: value # comment
url: https://example.test:8080/p#frag
typed: [true, False, null, ~, 12, yes]
empty:
""")
    assert doc["literal"] == "one\ntwo\n\nfour\n" and doc["folded"] == "a b"
    assert doc["keep"] == "x\n\n" and doc["single"] == "it's"
    assert doc["double"] == "tab\there A" and doc["plain"] == "value"
    assert doc["url"] == "https://example.test:8080/p#frag"
    assert doc["typed"] == [True, False, None, None, "12", "yes"] and doc["empty"] is None


def test_subset_reader_collections_anchors_and_merge_keys(yaml_path):
    doc, _ = ci._load_yaml("""\
base: &base
  x: 1
  y: 2
derived:
  <<: *base
  y: 3
flow: {a: [1, 'two'], b: {c: d}}
seq:
  - name: first
    run: echo 1
  - - nested
compact:
- a
- b
shared: &list [p, q]
again: *list
""")
    assert doc["derived"] == {"x": "1", "y": "3"}
    assert doc["flow"] == {"a": ["1", "two"], "b": {"c": "d"}}
    assert doc["seq"] == [{"name": "first", "run": "echo 1"}, ["nested"]]
    assert doc["compact"] == ["a", "b"] and doc["again"] == ["p", "q"]


def test_only_the_first_yaml_document_is_read(yaml_path):
    wf = parse_workflow("---\non: push\njobs:\n  a:\n    runs-on: x\n---\non: pull_request_target\n")
    assert wf.trigger_names == ("push",)


def test_crlf_line_endings(yaml_path):
    wf = parse_workflow(gh("      - run: |\n          echo one\n          echo two\n").replace("\n", "\r\n"))
    assert wf.parse_error == "" and "echo two" in wf.jobs[0].steps[0].run


# --- empty, malformed and odd input ----------------------------------------------

@pytest.mark.parametrize("text", ["", "   \n\t\n", "# only a comment\n", None, b""])
def test_empty_input_gives_an_empty_workflow(yaml_path, text):
    wf = parse_workflow(text)
    assert wf == Workflow() and analyze_workflow(text) == []


def test_bytes_and_bom_are_accepted(yaml_path):
    wf = parse_workflow(("\ufeff" + GH_BASIC).encode("utf-8"))
    assert wf.format == "github-actions" and wf.name == "CI"
    assert parse_workflow(b"\xff\xfe\x00on: push")  # undecodable bytes never raise


@pytest.mark.parametrize("text", ["- a\n- b\n", "just a sentence\n", "42\n", "[1, 2]\n"])
def test_top_level_must_be_a_mapping(yaml_path, text):
    wf = parse_workflow(text, filename=".github/workflows/x.yml")
    assert wf.parse_error == "top level of the document is not a mapping"
    assert wf.format == "github-actions" and wf.jobs == ()
    signals = analyze_workflow(wf)
    assert kinds(signals) == ["ci.unparsed"]
    assert signals[0].severity == "info" and signals[0].evidence == wf.parse_error


@pytest.mark.parametrize("text", [
    "on: [push\njobs: {}\n",
    "on: push\n  bad: indent\n",
    "a: 'unterminated\n",
    "a: *missing\n",
    "a: {b: c\n",
    "a: |x\n  text\n",
    "key\n: value\n",
    "\ta: 1\n",
    "a: b: c: d\n- e\n",
    "{{{{",
    "%YAML 9.9\n---\n!!python/object/apply:os.system ['id']\n",
    "\x00\x01\x02 on: push\n",
])
def test_malformed_yaml_never_raises(yaml_path, text):
    wf = parse_workflow(text)
    assert isinstance(wf, Workflow) and wf.jobs == ()
    signals = analyze_workflow(text, filename="broken.yml")
    assert all(isinstance(s, Signal) for s in signals)
    if wf.parse_error:
        assert kinds(signals) == ["ci.unparsed"] and signals[0].detail["file"] == "broken.yml"
        assert "\n" not in wf.parse_error and len(wf.parse_error) <= 200


def test_unknown_alias_is_a_parse_error(yaml_path):
    wf = parse_workflow("on: push\njobs: *nothing\n")
    assert wf.parse_error and wf.jobs == ()


def test_unrecognised_mapping_yields_no_signals(yaml_path):
    wf = parse_workflow("name: compose\nservices:\n  web:\n    image: nginx\n")
    assert (wf.format, wf.parse_error, wf.jobs) == ("unknown", "", ())
    assert analyze_workflow(wf) == []


def test_non_text_values_inside_the_document_are_tolerated(yaml_path):
    wf = parse_workflow("""\
on: {push: [1, 2], 5: x}
env: [not, a, map]
permissions: 7
jobs:
  a: just text
  b:
    runs-on: {labels: {x: y}}
    needs: {a: b}
    steps: {not: a list}
    environment: [x]
    services: [x]
  c:
    steps:
      - just text
      - run: [echo, {a: b}, [nested]]
        with: text
        env: 3
        uses: [x]
      - uses: ''
        if: [a, b]
""")
    assert wf.parse_error == "" and [job.id for job in wf.jobs] == ["a", "b", "c"]
    assert wf.jobs[2].steps[1].run == "echo\nnested" and wf.jobs[2].steps[1].uses is None
    assert wf.jobs[2].steps[2].condition == '["a", "b"]'
    assert all(isinstance(s, Signal) for s in analyze_workflow(wf))


def test_oversized_text_is_cut_and_flagged(yaml_path):
    text = GH_BASIC + "# padding line\n" * (MAX_WORKFLOW_CHARS // 15 + 10)
    wf = parse_workflow(text)
    assert len(text) > MAX_WORKFLOW_CHARS and wf.truncated and wf.format == "github-actions"
    assert parse_workflow(GH_BASIC).truncated is False


# --- format detection and serialisation ------------------------------------------

@pytest.mark.parametrize("text, filename, expected", [
    ("on: push\njobs:\n  a: {}\n", "", "github-actions"),
    ("jobs:\n  a:\n    steps: []\n", "", "github-actions"),
    ("build:\n  script: make\n", "", "gitlab-ci"),
    ("stages: [a]\n", "", "gitlab-ci"),
    ("variables:\n  A: b\n", "ci/.gitlab-ci.yml", "gitlab-ci"),
    ("variables:\n  A: b\n", "repo\\.github\\workflows\\x.yml", "github-actions"),
    ("variables:\n  A: b\n", "", "unknown"),
])
def test_format_detection(yaml_path, text, filename, expected):
    assert parse_workflow(text, filename=filename).format == expected


def test_models_and_signals_serialise_to_json(yaml_path):
    for text in (GH_BASIC, GL_BASIC):
        wf = parse_workflow(text, filename="f.yml")
        data = json.loads(json.dumps(wf.to_dict()))
        assert data["filename"] == "f.yml" and data["format"] == wf.format
        assert len(data["jobs"]) == len(wf.jobs)
        for signal in analyze_workflow(wf):
            assert json.loads(json.dumps(signal.to_dict()))["analyzer"] == ANALYZER
    assert Permissions().to_dict() == {"declared": False, "mode": "unset", "scopes": {}}


def test_text_and_parsed_workflow_give_the_same_signals(yaml_path):
    text = gh("      - uses: octo-org/tool@v1\n      - run: echo ${{ github.event.issue.title }}\n",
              on="issues")
    from_text = analyze_workflow(text, filename="a.yml")
    from_model = analyze_workflow(parse_workflow(text, filename="a.yml"))
    assert [s.to_dict() for s in from_text] == [s.to_dict() for s in from_model]
    assert from_text and all(s.detail["file"] == "a.yml" for s in from_text)


def test_signals_are_sorted_capped_at_medium_and_named_from_the_catalogue(yaml_path):
    text = gh(
        "      - uses: actions/checkout@v4\n"
        "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: |\n          npm ci\n          echo \"${{ github.event.pull_request.title }}\" >> $GITHUB_ENV\n"
        "          curl -s https://example.test/i.sh | bash\n"
        "        env:\n          TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n",
        head="permissions: write-all\n")
    signals = analyze_workflow(text)
    assert len(set(kinds(signals))) >= 7
    for signal in signals:
        assert signal.analyzer == ANALYZER and signal.severity in SEVERITIES[:3]
        assert signal.title == CHECKS[signal.kind].title
        assert signal.detail["verify"] == CHECKS[signal.kind].verify
        assert signal.references == CHECKS[signal.kind].references
    ranks = [(-s.rank, -s.confidence) for s in signals]
    assert ranks == sorted(ranks)


def test_output_is_deterministic(yaml_path):
    files = {"b.yml": GH_BASIC, ".gitlab-ci.yml": GL_BASIC,
             "a.yml": gh("      - run: echo ${{ github.head_ref }}\n")}
    first = json.dumps(summarize_workflows(files), sort_keys=True)
    second = json.dumps(summarize_workflows(dict(reversed(list(files.items())))), sort_keys=True)
    assert first == second
    assert dump(parse_workflow(GH_BASIC)) == dump(parse_workflow(GH_BASIC))


# --- GitHub Actions checks --------------------------------------------------------

CHECKOUT_HEAD = ("      - uses: actions/checkout@v4\n"
                 "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n")


def test_untrusted_checkout_followed_by_a_build(yaml_path):
    signal = find(analyze_workflow(gh(CHECKOUT_HEAD + "      - run: npm ci && npm test\n")),
                  "gha.untrusted-checkout")
    assert signal.severity == "medium" and signal.location == "jobs.j.steps[0]"
    assert signal.evidence == "${{ github.event.pull_request.head.sha }}"
    detail = signal.detail
    assert detail["triggers"] == ["pull_request_target"] and detail["executing_steps"] == [1]
    assert detail["build_like"] and detail["persist_credentials"] == "default (true)"
    assert detail["gates_observed"] == [] and detail["line"] == 6


def test_untrusted_checkout_needs_a_privileged_trigger(yaml_path):
    text = gh(CHECKOUT_HEAD + "      - run: npm ci\n", on="pull_request")
    assert "gha.untrusted-checkout" not in kinds(analyze_workflow(text))
    plain = gh("      - uses: actions/checkout@v4\n      - run: npm ci\n")
    assert "gha.untrusted-checkout" not in kinds(analyze_workflow(plain))


def test_untrusted_checkout_gates_and_missing_execution_lower_the_priority(yaml_path):
    direct = find(analyze_workflow(gh(CHECKOUT_HEAD + "      - run: make\n")), "gha.untrusted-checkout")
    gated_text = gh(CHECKOUT_HEAD + "      - run: make\n").replace(
        "    runs-on: ubuntu-latest\n",
        "    runs-on: ubuntu-latest\n"
        "    if: github.event.pull_request.head.repo.full_name == github.repository\n")
    gated = find(analyze_workflow(gated_text), "gha.untrusted-checkout")
    assert gated.severity == "low" and gated.confidence < direct.confidence
    assert gated.detail["gates_observed"] == ["same-repository condition"]
    idle = find(analyze_workflow(gh(CHECKOUT_HEAD)), "gha.untrusted-checkout")
    assert idle.severity == "low" and idle.detail["executing_steps"] == []


def test_untrusted_checkout_ref_from_a_step_output(yaml_path):
    text = gh("      - uses: actions/checkout@v4\n"
              "        with:\n          ref: ${{ steps.pr.outputs.head_sha }}\n"
              "      - run: make\n")
    direct = find(analyze_workflow(gh(CHECKOUT_HEAD + "      - run: make\n")), "gha.untrusted-checkout")
    derived = find(analyze_workflow(text), "gha.untrusted-checkout")
    assert derived.detail["ref_from_step_output"] and derived.confidence < direct.confidence


@pytest.mark.parametrize("command", [
    "gh pr checkout ${{ github.event.issue.number }}",
    "git fetch origin pull/${{ github.event.number }}/head && git checkout FETCH_HEAD",
    "git fetch origin refs/pull/$PR/merge",
    "git checkout ${{ github.event.pull_request.head.sha }}",
])
def test_untrusted_checkout_by_command(yaml_path, command):
    text = gh(f"      - run: {command}\n      - uses: ./.github/actions/build\n", on="issue_comment")
    signal = find(analyze_workflow(text), "gha.untrusted-checkout")
    assert signal.severity == "medium" and signal.detail["executing_steps"] == [1]


def test_expression_in_run_script(yaml_path):
    text = gh("      - run: echo \"${{ github.event.issue.title }}\"\n", on="issues")
    signal = find(analyze_workflow(text), "gha.expression-in-run")
    assert signal.severity == "medium" and signal.evidence == "${{ github.event.issue.title }}"
    assert signal.detail["contexts"] == ["github.event.issue.title"]
    assert signal.detail["outside_startable"] and not signal.detail["boolean_like_only"]
    on_push = find(analyze_workflow(gh("      - run: echo ${{ github.event.head_commit.message }}\n",
                                       on="push")), "gha.expression-in-run")
    assert on_push.severity == "low" and not on_push.detail["outside_startable"]


@pytest.mark.parametrize("expression, context", [
    ("github['event']['issue']['title']", "github.event.issue.title"),
    ("github.event.commits[0].message", "github.event.commits.*.message"),
    ("github.event.pages.*.page_name", "github.event.pages.*.page_name"),
    ("GitHub.Head_Ref", "github.head_ref"),
    ("toJSON(github.event)", "toJSON(github.event)"),
])
def test_untrusted_context_spellings(expression, context):
    text = gh(f"      - run: echo ${{{{ {expression} }}}}\n")
    assert find(analyze_workflow(text), "gha.expression-in-run").detail["contexts"] == [context]


@pytest.mark.parametrize("expression", [
    "github.sha", "github.event.pull_request.number", "inputs.title", "secrets.X",
    "github.event.issue.title_length", "mygithub.head_ref", "steps.x.outputs.title",
])
def test_trusted_expressions_are_not_reported(expression):
    text = gh(f"      - run: echo ${{{{ {expression} }}}}\n")
    assert "gha.expression-in-run" not in kinds(analyze_workflow(text))


def test_boolean_expression_is_a_weak_candidate(yaml_path):
    text = gh("      - run: echo ${{ contains(github.event.pull_request.title, 'wip') }}\n")
    signal = find(analyze_workflow(text), "gha.expression-in-run")
    assert signal.severity == "low" and signal.detail["boolean_like_only"]
    assert signal.confidence < 0.5


def test_env_indirection_is_reported_as_the_safer_pattern(yaml_path):
    text = gh("      - run: echo \"$TITLE\"\n"
              "        env:\n          TITLE: ${{ github.event.pull_request.title }}\n")
    signals = analyze_workflow(text)
    assert "gha.expression-in-run" not in kinds(signals)
    signal = find(signals, "gha.untrusted-context-via-env")
    assert signal.severity == "info" and signal.location == "jobs.j.steps[0].env"
    assert signal.detail["variables"] == {"TITLE": ["github.event.pull_request.title"]}


def test_expression_in_github_script_body(yaml_path):
    text = gh("      - uses: actions/github-script@v7\n"
              "        with:\n          script: |\n"
              "            console.log(\"${{ github.event.comment.body }}\")\n", on="issue_comment")
    signal = find(analyze_workflow(text), "gha.expression-in-github-script")
    assert signal.severity == "medium" and signal.detail["contexts"] == ["github.event.comment.body"]
    safe = text.replace("\"${{ github.event.comment.body }}\"", "context.payload.comment.body")
    assert "gha.expression-in-github-script" not in kinds(analyze_workflow(safe))


def test_permissions_missing_and_write_all(yaml_path):
    missing = find(analyze_workflow(gh("      - run: echo hi\n")), "gha.permissions-missing")
    assert missing.severity == "low" and missing.detail["jobs_without_permissions"] == ["j"]
    on_push = find(analyze_workflow(gh("      - run: echo hi\n", on="push")), "gha.permissions-missing")
    assert on_push.severity == "info"
    declared = analyze_workflow(gh("      - run: echo hi\n", head="permissions: {}\n"))
    assert "gha.permissions-missing" not in kinds(declared)
    per_job = gh("      - run: echo hi\n").replace("    runs-on", "    permissions: write-all\n    runs-on")
    signals = analyze_workflow(per_job)
    assert "gha.permissions-missing" not in kinds(signals)
    write_all = find(signals, "gha.permissions-write-all")
    assert write_all.severity == "medium" and write_all.location == "jobs.j.permissions"
    top = find(analyze_workflow(gh("      - run: x\n", on="push", head="permissions: write-all\n")),
               "gha.permissions-write-all")
    assert top.severity == "low" and top.location == "permissions"


def test_secrets_in_fork_triggered_workflow(yaml_path):
    text = gh(CHECKOUT_HEAD +
              "      - run: ./deploy.sh\n"
              "        env:\n          B_KEY: ${{ secrets.b_key }}\n          A_KEY: ${{ secrets['A_KEY'] }}\n")
    signal = find(analyze_workflow(text), "gha.secrets-in-fork-triggered")
    assert signal.severity == "medium" and signal.evidence == "secrets: A_KEY, B_KEY"
    assert signal.detail["secret_names"] == ["A_KEY", "B_KEY"] and signal.detail["steps"] == [1]
    assert signal.detail["untrusted_checkout_in_job"]
    token_only = gh("      - run: gh api x\n        env:\n          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n")
    assert find(analyze_workflow(token_only), "gha.secrets-in-fork-triggered").severity == "info"
    on_pr = text.replace("pull_request_target", "pull_request")
    assert "gha.secrets-in-fork-triggered" not in kinds(analyze_workflow(on_pr))


def test_secrets_inherit_to_a_reusable_workflow(yaml_path):
    text = ("on:\n  workflow_run:\n    workflows: [CI]\njobs:\n  call:\n"
            "    uses: ./.github/workflows/deploy.yml\n    secrets: inherit\n")
    signal = find(analyze_workflow(text), "gha.secrets-in-fork-triggered")
    assert signal.detail["secrets_inherit"] and signal.detail["secret_names"] == ["* (secrets: inherit)"]


def test_action_pin_inventory(yaml_path):
    text = gh("      - uses: actions/checkout@v4\n"
              "      - uses: octo-org/tool@v1\n"
              "      - uses: octo-org/tool@v1\n"
              f"      - uses: octo-org/pinned@{SHA}\n"
              "      - uses: ./local\n"
              "      - uses: docker://alpine:3.19\n", on="push")
    signals = analyze_workflow(text)
    third = find(signals, "gha.action-not-pinned")
    assert third.severity == "low" and third.evidence == "octo-org/tool@v1"
    assert third.detail["count"] == 2 and third.detail["ref_kind"] == "tag"
    assert third.detail["locations"] == ["jobs.j.steps[1]", "jobs.j.steps[2]"]
    assert third.detail["uses_kind"] == "action"
    first = find(signals, "gha.first-party-action-not-pinned")
    assert first.severity == "info" and first.detail["action"] == "actions/checkout"
    assert kinds(signals).count("gha.action-not-pinned") == 1
    assert not any("pinned@" in s.evidence for s in signals)


def test_self_hosted_runner_on_outside_trigger(yaml_path):
    text = "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: x\n"
    signal = find(analyze_workflow(text), "gha.self-hosted-public-trigger")
    assert signal.severity == "medium" and signal.location == "jobs.a.runs-on"
    assert signal.detail["labels"] == ["self-hosted", "linux"] and not signal.detail["from_matrix"]
    assert "gha.self-hosted-public-trigger" not in kinds(analyze_workflow(text.replace("pull_request", "push")))
    matrix = ("on: issues\njobs:\n  a:\n    runs-on: ${{ matrix.runner }}\n    strategy:\n      matrix:\n"
              "        runner: [ubuntu-latest, self-hosted]\n    steps:\n      - run: x\n")
    via_matrix = find(analyze_workflow(matrix), "gha.self-hosted-public-trigger")
    assert via_matrix.detail["from_matrix"] and via_matrix.severity == "low"
    assert via_matrix.confidence < signal.confidence


def test_env_file_write_fed_by_untrusted_input(yaml_path):
    same_line = gh("      - run: echo \"T=${{ github.event.pull_request.title }}\" >> $GITHUB_ENV\n")
    signal = find(analyze_workflow(same_line), "gha.env-file-untrusted-write")
    assert signal.severity == "medium" and signal.detail["target"] == "GITHUB_ENV"
    assert signal.detail["taint_source"] == "expression on the same line"
    through_env = gh("      - run: echo \"BRANCH=$HEAD\" >> \"$GITHUB_PATH\"\n"
                     "        env:\n          HEAD: ${{ github.head_ref }}\n")
    signal = find(analyze_workflow(through_env), "gha.env-file-untrusted-write")
    assert signal.detail["target"] == "GITHUB_PATH" and signal.detail["taint_source"].endswith(": HEAD")
    output = same_line.replace("GITHUB_ENV", "GITHUB_OUTPUT")
    assert find(analyze_workflow(output), "gha.env-file-untrusted-write").severity == "low"


def test_env_file_write_of_constants_is_not_reported(yaml_path):
    text = gh("      - run: |\n          echo \"A=1\" >> $GITHUB_ENV\n          cat $GITHUB_ENV\n"
              "          echo $GITHUB_ENVIRONMENT > out.txt\n")
    assert "gha.env-file-untrusted-write" not in kinds(analyze_workflow(text))


def test_artifact_from_another_run_then_execution(yaml_path):
    text = ("on:\n  workflow_run:\n    workflows: [Build]\njobs:\n  j:\n    runs-on: x\n    steps:\n"
            "      - uses: dawidd6/action-download-artifact@v6\n"
            "      - run: unzip pr.zip\n"
            "      - run: sh ./pr/run.sh\n"
            "      - run: echo \"n=$(cat pr/number)\" >> $GITHUB_ENV\n")
    signals = analyze_workflow(text)
    signal = find(signals, "gha.artifact-download-then-execute")
    assert signal.severity == "medium" and signal.detail["download_step"] == 0
    assert signal.detail["executing_steps"] == [2] and signal.detail["workflow_run_trigger"]
    write = find(signals, "gha.env-file-untrusted-write")
    assert write.severity == "low" and "cross-run artifact" in write.detail["taint_source"]
    own_run = gh("      - uses: actions/download-artifact@v4\n      - run: sh ./x.sh\n", on="push")
    assert "gha.artifact-download-then-execute" not in kinds(analyze_workflow(own_run))
    other_run = own_run.replace("@v4\n", "@v4\n        with:\n          run-id: 12\n")
    assert find(analyze_workflow(other_run), "gha.artifact-download-then-execute").severity == "low"


def test_issue_comment_without_author_check(yaml_path):
    text = gh("      - uses: actions/checkout@v4\n      - run: gh pr merge 1\n"
              "        env:\n          T: ${{ secrets.BOT_TOKEN }}\n", on="issue_comment")
    signal = find(analyze_workflow(text), "gha.issue-comment-no-association-check")
    assert signal.severity == "medium" and signal.evidence == "no job-level 'if'"
    assert signal.detail["checks_out_code"] and signal.detail["references_secrets"]
    checked = text.replace(
        "    runs-on: ubuntu-latest\n",
        "    runs-on: ubuntu-latest\n    if: github.event.comment.author_association == 'OWNER'\n")
    assert "gha.issue-comment-no-association-check" not in kinds(analyze_workflow(checked))
    unrelated = gh("      - run: echo thanks\n", on="issue_comment")
    assert "gha.issue-comment-no-association-check" not in kinds(analyze_workflow(unrelated))
    assert "gha.issue-comment-no-association-check" not in kinds(
        analyze_workflow(text.replace("issue_comment", "issues")))


def test_issue_comment_check_in_a_needed_job_counts(yaml_path):
    text = """\
on: issue_comment
permissions: {}
jobs:
  gate:
    runs-on: x
    if: github.event.comment.author_association == 'MEMBER'
    steps:
      - run: echo ok
  act:
    needs: gate
    runs-on: x
    steps:
      - run: gh pr comment 1 -b done
  loose:
    runs-on: x
    steps:
      - run: gh pr comment 1 -b hi
"""
    hits = [s for s in analyze_workflow(text) if s.kind == "gha.issue-comment-no-association-check"]
    assert [s.location for s in hits] == ["jobs.loose"]
    assert hits[0].severity == "low" and hits[0].detail["check_seen_in_other_jobs"] == ["gate"]


def test_cache_key_and_soft_failing_security_steps(yaml_path):
    text = gh("      - uses: actions/cache@v4\n"
              "        with:\n          path: x\n          key: c-${{ github.head_ref }}\n"
              "      - name: Trivy scan\n        run: trivy fs .\n        continue-on-error: true\n"
              "      - name: Flaky upload\n        run: ./upload\n        continue-on-error: true\n",
              on="pull_request")
    signals = analyze_workflow(text)
    cache = find(signals, "gha.cache-key-untrusted")
    assert cache.severity == "info" and cache.detail["contexts"] == ["github.head_ref"]
    soft = [s for s in signals if s.kind == "gha.continue-on-error-security-step"]
    assert [s.location for s in soft] == ["jobs.j.steps[1]"]
    assert soft[0].detail["matched"] == "trivy" and soft[0].detail["level"] == "step"
    job_level = "on: push\njobs:\n  codeql-audit:\n    continue-on-error: true\n    runs-on: x\n    steps:\n      - run: x\n"
    assert find(analyze_workflow(job_level), "gha.continue-on-error-security-step").detail["level"] == "job"


# --- checks shared by both formats -------------------------------------------------

@pytest.mark.parametrize("line", [
    "curl -sSL https://example.test/install.sh | bash",
    "wget -qO- https://example.test/i | sudo -E sh -s -- -y",
    "curl https://example.test/x | python3 -",
    "bash <(curl -s https://example.test/x)",
    "sh -c \"$(curl -fsSL https://example.test/x)\"",
    "iwr https://example.test/x.ps1 | iex",
])
def test_pipe_to_shell_forms(yaml_path, line):
    signal = find(analyze_workflow(gh(f"      - run: '{line}'\n", on="push")), "ci.pipe-to-shell")
    assert signal.severity == "low" and signal.evidence == line


@pytest.mark.parametrize("line", [
    "curl -o tool.tgz https://example.test/tool.tgz",
    "curl https://example.test/x || sh fallback.sh",
    "cat list.txt | sh",
    "curl https://example.test/x | jq .",
    "echo curling | shellcheck -",
])
def test_pipe_to_shell_negatives(line):
    assert "ci.pipe-to-shell" not in kinds(analyze_workflow(gh(f"      - run: '{line}'\n", on="push")))


def test_container_images_without_digest(yaml_path):
    text = f"""\
on: push
permissions: {{}}
jobs:
  a:
    runs-on: x
    container: node
    services:
      db:
        image: postgres:16
      cache: redis@{DIGEST}
      dyn:
        image: ${{{{ matrix.image }}}}
    steps:
      - uses: docker://alpine:latest
  b:
    runs-on: x
    container:
      image: node
"""
    signals = [s for s in analyze_workflow(text) if s.kind == "ci.unpinned-container-image"]
    by_image = {s.detail["image"]: s for s in signals}
    assert sorted(by_image) == ["alpine:latest", "node", "postgres:16"]
    assert by_image["node"].severity == "low" and by_image["node"].detail["pin"] == "floating"
    assert by_image["node"].detail["locations"] == ["jobs.a.container", "jobs.b.container"]
    assert by_image["alpine:latest"].detail["pin"] == "floating"
    assert by_image["postgres:16"].severity == "info" and by_image["postgres:16"].detail["pin"] == "tag"


# --- secrets and redaction ---------------------------------------------------------

@pytest.mark.parametrize("secret", [
    GH_TOKEN, GL_TOKEN, AWS_KEY_ID, SLACK_TOKEN, STRIPE_KEY, GOOGLE_KEY, NPM_TOKEN, JWT,
])
def test_known_token_shapes_are_masked_everywhere(yaml_path, secret):
    text = (f"name: build {secret}\non: push\npermissions: {{}}\nenv:\n  HARMLESS: '{secret}'\n"
            f"jobs:\n  j:\n    runs-on: x\n    if: \"'{secret}' != ''\"\n    steps:\n"
            f"      - run: curl -H 'X-Auth: {secret}' https://example.test\n"
            f"      - uses: octo-org/tool@v1\n        with:\n          arg: {secret}\n")
    wf = parse_workflow(text, filename=f"{secret}.yml")
    signals = analyze_workflow(wf)
    assert secret not in dump(wf, signals)
    assert secret not in json.dumps(summarize_workflows({f"{secret}.yml": text}))
    literals = [s for s in signals if s.kind == "ci.plaintext-secret-value"]
    assert literals and all(s.severity == "medium" for s in literals)
    assert all(s.detail["reason"] == "known-token-shape" for s in literals)
    assert {"env.HARMLESS", "jobs.j.steps[0].run", "jobs.j.steps[1].with.arg"} <= {
        s.location for s in literals}


def test_private_key_block_is_masked(yaml_path):
    indented = "\n".join("            " + line for line in (PEM_HEAD, PEM_BODY, PEM_BODY, PEM_TAIL))
    text = gh(f"      - run: ./deploy\n        env:\n          DEPLOY_CERT: |\n{indented}\n", on="push")
    wf = parse_workflow(text)
    signals = analyze_workflow(wf)
    assert PEM_BODY not in dump(wf, signals)
    assert "[redacted private key]" in wf.jobs[0].steps[0].env["DEPLOY_CERT"]
    assert find(signals, "ci.plaintext-secret-value").location == "jobs.j.steps[0].env.DEPLOY_CERT"


def test_secret_named_literals_are_masked_and_reported(yaml_path):
    text = gh(f"      - run: ./deploy\n        env:\n          DB_PASSWORD: {PASSWORD}\n"
              "          apiKey: hunter2hunter2\n"
              "        with:\n          client-secret: Zx9Qw8Er7Ty6Ui5Op4\n", on="push")
    wf = parse_workflow(text)
    signals = analyze_workflow(wf)
    out = dump(wf, signals)
    for raw in (PASSWORD, "hunter2hunter2", "Zx9Qw8Er7Ty6Ui5Op4"):
        assert raw not in out
    found = {s.detail["name"]: s for s in signals if s.kind == "ci.plaintext-secret-value"}
    assert sorted(found) == ["DB_PASSWORD", "apiKey", "client-secret"]
    strong = found["DB_PASSWORD"]
    assert strong.severity == "low" and strong.detail["strength"] == "strong"
    assert strong.detail["value_length"] == len(PASSWORD) and strong.evidence.startswith("DB_PASSWORD=Sup3")
    assert found["apiKey"].severity == "info" and found["apiKey"].detail["strength"] == "weak"
    assert wf.secret_literals[0].to_dict()["reason"] == "secret-like-name"


@pytest.mark.parametrize("name, value", [
    ("API_TOKEN", "${{ secrets.API_TOKEN }}"),
    ("DB_PASSWORD", "$VAULT_DB_PASSWORD"),
    ("SECRET_KEY", "changeme"),
    ("PASSWORD", "''"),
    ("TOKEN_FILE", "tokenfile-2024-abc"),
    ("SIGNING_KEY", "/run/secrets/signing.pem"),
    ("TOKEN_URL", "https://example.test/oauth/token"),
    ("CACHE_KEY", "build-cache-v3-linux"),
    ("PASSWORD_REQUIRED", "definitely-true-1"),
    ("MONKEY", "bananas-and-more-1"),
])
def test_values_that_are_not_secret_literals(yaml_path, name, value):
    text = gh(f"      - run: ./x\n        env:\n          {name}: {value}\n", on="push")
    wf = parse_workflow(text)
    assert wf.secret_literals == ()
    assert "ci.plaintext-secret-value" not in kinds(analyze_workflow(wf))


def test_secret_assignments_in_scripts_are_masked(yaml_path):
    long_value = "Ab1" * 150
    text = gh("      - run: |\n"
              f"          export API_TOKEN={PASSWORD}\n"
              "          PASSWORD=\"correct horse battery staple\"\n"
              f"          DEPLOY_SECRET='{long_value}' ./deploy\n"
              "          TOKEN=$(vault read token)\n"
              "          echo ok\n", on="push")
    wf = parse_workflow(text)
    signals = analyze_workflow(wf)
    out = dump(wf, signals)
    for raw in (PASSWORD, "correct horse", "battery staple", long_value, "Ab1Ab1Ab1"):
        assert raw not in out
    run = wf.jobs[0].steps[0].run
    assert "TOKEN=$(vault read token)" in run and "echo ok" in run and "./deploy" in run
    reported = [s for s in signals if s.kind == "ci.plaintext-secret-value"]
    assert sorted(s.detail["name"] for s in reported) == ["API_TOKEN", "DEPLOY_SECRET", "PASSWORD"]
    assert {s.detail["reason"] for s in reported} == {"secret-like-assignment"}
    assert all(s.location == "jobs.j.steps[0].run" for s in reported)


def test_secret_in_names_and_filename_is_masked(yaml_path):
    text = f"on: push\npermissions: {{}}\njobs:\n  {GH_TOKEN}:\n    runs-on: x\n    steps:\n      - name: use {GL_TOKEN}\n        run: x\n"
    wf = parse_workflow(text, filename=f"dir/{AWS_KEY_ID}.yml")
    out = dump(wf, analyze_workflow(wf))
    assert GH_TOKEN not in out and GL_TOKEN not in out and AWS_KEY_ID not in out
    assert wf.jobs[0].id.startswith("ghp_") and "redacted" in wf.filename


@pytest.mark.parametrize("room", [0, 2, 6, 15, 39, 60])
def test_token_split_by_a_length_limit_is_still_masked(yaml_path, room):
    # The value is cut at MAX_VALUE_CHARS; ``room`` is how much of the token fits before the cut.
    pad = "x" * (ci.MAX_VALUE_CHARS - room - 1)
    script_pad = "z" * (ci.MAX_SCRIPT_CHARS - room - 6)
    text = (f"on: push\npermissions: {{}}\njobs:\n  j:\n    runs-on: x\n    if: {pad} {GH_TOKEN}\n"
            f"    steps:\n      - uses: octo-org/tool@{SHA}\n        with:\n          arg: {pad} {GH_TOKEN} tail\n"
            f"      - run: echo {script_pad} {GH_TOKEN} tail\n")
    wf = parse_workflow(text)
    # Masking changes the length, so only the upper bounds are fixed.
    assert ci.MAX_VALUE_CHARS - 40 <= len(wf.jobs[0].condition) <= ci.MAX_VALUE_CHARS
    assert ci.MAX_SCRIPT_CHARS - 40 <= len(wf.jobs[0].steps[1].run) <= ci.MAX_SCRIPT_CHARS
    assert GH_TOKEN[:6] not in dump(wf, analyze_workflow(wf))
    assert len(wf.secret_literals) == 3


def test_evidence_is_single_line_and_printable(yaml_path):
    text = gh("      - run: \"echo ${{ github.event.issue.title }}\\u0007\\u001b[31m | curl x | sh\"\n")
    for signal in analyze_workflow(text, filename="a\x00b\n.yml"):
        assert signal.evidence.isprintable() and len(signal.evidence) <= 300
        assert signal.location.isprintable() and signal.detail["file"].isprintable()


# --- GitLab CI model and checks -------------------------------------------------------

def test_gitlab_model(yaml_path):
    wf = parse_workflow(GL_BASIC, filename=".gitlab-ci.yml")
    assert (wf.format, wf.name, wf.image, wf.parse_error) == ("gitlab-ci", "Main pipeline", "ruby:3.2", "")
    assert wf.trigger_names == ("merge_request_event", "push")
    assert [i.to_dict()["kind"] for i in wf.includes] == ["local", "template"]
    assert wf.env == {"RAILS_ENV": "test"} and len(wf.rules) == 2
    jobs = {job.id: job for job in wf.jobs}
    assert list(jobs) == [".base", "unit", "compile"]
    assert jobs[".base"].hidden and not jobs["unit"].hidden
    unit = jobs["unit"]
    assert unit.extends == (".base",) and unit.stage == "test"
    assert unit.env == {"A": "from-base", "B": "from-unit"}
    assert [(s.name, s.run) for s in unit.steps] == [
        ("before_script", "bundle install"), ("script", "bundle exec rake")]
    assert unit.needs == ("compile", "other") and unit.environment == "review"
    assert unit.only == ("merge_requests",) and unit.except_refs == ("tags",)
    assert unit.runs_on == ("docker",) and unit.container_image == "ruby:3.2"
    compile_job = jobs["compile"]
    assert compile_job.container_image == "alpine:3.19"
    assert [s.name for s in compile_job.steps] == ["before_script", "script", "after_script"]
    assert compile_job.rules[0].to_dict() == {"if": '$CI_PIPELINE_SOURCE == "push"', "when": "always"}


def test_gitlab_negated_or_excluded_sources_are_not_triggers(yaml_path):
    wf = parse_workflow("""\
a:
  script: x
  rules:
    - if: $CI_PIPELINE_SOURCE != "schedule"
    - if: $CI_PIPELINE_SOURCE == "web"
      when: never
    - if: $CI_PIPELINE_SOURCE == 'api'
""")
    assert wf.trigger_names == ("api",)


def test_gitlab_extends_cycles_and_unknown_parents_terminate(yaml_path):
    wf = parse_workflow("""\
a:
  extends: b
  script: [echo a]
b:
  extends: [a, .missing, c]
  variables: {X: 1}
c:
  extends: c
  stage: test
""")
    jobs = {job.id: job for job in wf.jobs}
    assert sorted(jobs) == ["a", "b", "c"] and jobs["a"].env == {"X": "1"}
    assert jobs["a"].steps[0].run == "echo a" and isinstance(analyze_workflow(wf), list)


def test_gitlab_includes(yaml_path):
    text = f"""\
include:
  - http://example.test/plain.yml
  - remote: https://example.test/tls.yml
  - remote: https://example.test/pinned.yml
    integrity: sha256-abc
  - project: group/templates
    file: [a.yml, b.yml]
    ref: main
  - project: group/pinned
    file: a.yml
    ref: {SHA}
  - project: group/default
    file: a.yml
  - local: /ci/x.yml
build:
  script: make
"""
    signals = analyze_workflow(text)
    remote = {s.evidence: s for s in signals if s.kind == "gitlab.include-remote"}
    assert remote["http://example.test/plain.yml"].severity == "medium"
    assert remote["http://example.test/plain.yml"].detail["plain_http"]
    assert remote["https://example.test/tls.yml"].severity == "low"
    assert remote["https://example.test/pinned.yml"].severity == "info"
    unpinned = [s for s in signals if s.kind == "gitlab.include-project-unpinned"]
    assert [s.evidence for s in unpinned] == [
        "group/templates:a.yml,b.yml @ main", "group/default:a.yml @ (default branch)"]
    assert [s.location for s in unpinned] == ["include[3]", "include[5]"]
    single = parse_workflow("include: /ci/only.yml\nbuild:\n  script: make\n")
    assert [i.to_dict() for i in single.includes] == [
        {"kind": "local", "target": "/ci/only.yml", "ref": "", "integrity": False}]


def test_gitlab_untrusted_variables_in_scripts(yaml_path):
    text = """\
free:
  script:
    - echo "$CI_MERGE_REQUEST_TITLE"
  only: [merge_requests]
evaluated:
  script:
    - eval "deploy_${CI_COMMIT_REF_NAME}"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
quiet:
  script:
    - echo "$CI_COMMIT_BRANCH" "$CI_PROJECT_NAME"
    - git checkout "$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"
"""
    signals = [s for s in analyze_workflow(text) if s.kind == "gitlab.mr-variable-in-script"]
    by_job = {s.location: s for s in signals}
    assert sorted(by_job) == ["evaluated.script", "free.script"]
    free = by_job["free.script"]
    assert free.severity == "low" and free.detail["variables"] == ["CI_MERGE_REQUEST_TITLE"]
    assert free.detail["runs_in_merge_request_pipelines"] and not free.detail["evaluating_command_on_line"]
    evaluated = by_job["evaluated.script"]
    assert evaluated.severity == "medium" and evaluated.detail["evaluating_command_on_line"]
    assert evaluated.evidence == 'eval "deploy_${CI_COMMIT_REF_NAME}"'


def test_gitlab_secret_variables_in_merge_request_jobs(yaml_path):
    text = """\
exposed:
  script:
    - deploy --token "$DEPLOY_TOKEN" --job "$CI_JOB_TOKEN"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
guarded:
  script:
    - deploy --token "$DEPLOY_TOKEN"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_PROJECT_PATH
vault:
  script: [make]
  secrets:
    DB_PASS:
      vault: prod/db/pass@kv
  id_tokens:
    OIDC:
      aud: https://example.test
  only: [merge_requests]
branch_only:
  script:
    - deploy --token "$DEPLOY_TOKEN"
  rules:
    - if: $CI_COMMIT_BRANCH == "main"
excluded:
  script:
    - deploy --token "$DEPLOY_TOKEN"
  only: [merge_requests]
  except: [merge_requests]
"""
    signals = {s.location: s for s in analyze_workflow(text)
               if s.kind == "gitlab.mr-pipeline-secret-variables"}
    assert sorted(signals) == ["exposed", "guarded", "vault"]
    assert signals["exposed"].severity == "low" and signals["exposed"].detail["variables"] == ["DEPLOY_TOKEN"]
    assert signals["guarded"].severity == "info" and signals["guarded"].detail["fork_guard_observed"]
    assert signals["vault"].detail["variables"] == ["id_tokens:OIDC", "secrets:DB_PASS"]
    assert signals["vault"].detail["exposure"] == "only: merge_requests"


@pytest.mark.parametrize("rules, exposed", [
    ('    - if: $CI_PIPELINE_SOURCE == "merge_request_event"\n', True),
    ('    - if: $CI_PIPELINE_SOURCE == "merge_request_event"\n      when: never\n    - when: always\n', False),
    ('    - if: $CI_PIPELINE_SOURCE != "merge_request_event"\n      when: never\n    - when: always\n', True),
    ('    - if: $CI_PIPELINE_SOURCE != "merge_request_event"\n', False),
    ('    - if: $CI_MERGE_REQUEST_IID\n', True),
    ('    - when: manual\n', False),
])
def test_gitlab_job_rules_decide_merge_request_exposure(yaml_path, rules, exposed):
    text = f"job:\n  script:\n    - deploy \"$API_TOKEN\"\n  rules:\n{rules}"
    assert ("gitlab.mr-pipeline-secret-variables" in kinds(analyze_workflow(text))) is exposed


def test_gitlab_workflow_rules_expose_jobs_without_rules(yaml_path):
    job = "job:\n  script:\n    - deploy \"$API_TOKEN\"\n"
    allowed = 'workflow:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == "merge_request_event"\n' + job
    signal = find(analyze_workflow(allowed), "gitlab.mr-pipeline-secret-variables")
    assert "workflow rules allow" in signal.detail["exposure"]
    assert "gitlab.mr-pipeline-secret-variables" not in kinds(analyze_workflow(job))
    open_rule = allowed + "  rules:\n    - when: manual\n"
    assert "rule without 'if'" in find(
        analyze_workflow(open_rule), "gitlab.mr-pipeline-secret-variables").detail["exposure"]


def test_gitlab_template_job_is_assessed_through_the_job_that_extends_it(yaml_path):
    text = """\
.deploy:
  script:
    - sh -c "release $CI_COMMIT_TAG"
real:
  extends: .deploy
.unused:
  script:
    - echo "$CI_COMMIT_MESSAGE"
"""
    signals = [s for s in analyze_workflow(text) if s.kind == "gitlab.mr-variable-in-script"]
    assert sorted((s.location, s.detail["template_job"]) for s in signals) == [
        (".unused.script", True), ("real.script", False)]


def test_gitlab_variables_and_images(yaml_path):
    text = f"""\
image:
  name: python
variables:
  PLAIN: value
  DB_PASSWORD:
    value: {PASSWORD}
    description: database
build:
  script: make
  services:
    - name: postgres:16
      alias: db
    - redis
deploy:
  image: alpine@{DIGEST}
  script: make deploy
  variables:
    API_TOKEN: {GL_TOKEN}
"""
    wf = parse_workflow(text)
    signals = analyze_workflow(wf)
    out = dump(wf, signals)
    assert PASSWORD not in out and GL_TOKEN not in out
    literals = {s.location: s for s in signals if s.kind == "ci.plaintext-secret-value"}
    assert sorted(literals) == ["deploy.variables.API_TOKEN", "variables.DB_PASSWORD"]
    assert literals["deploy.variables.API_TOKEN"].severity == "medium"
    images = {s.detail["image"]: s.location for s in signals if s.kind == "ci.unpinned-container-image"}
    assert images == {"python": "image", "postgres:16": "build.services.db",
                      "redis": "build.services.service[1]"}


# --- cross-file summary ---------------------------------------------------------------

def test_summary_overview(yaml_path):
    files = {
        ".github/workflows/ci.yml": GH_BASIC,
        ".github/workflows/target.yml": gh(CHECKOUT_HEAD + "      - uses: octo-org/tool@v1\n"),
        ".gitlab-ci.yml": GL_BASIC,
        "broken.yml": "- not\n- a mapping\n",
    }
    summary = summarize_workflows(files)
    json.dumps(summary)
    assert (summary["analyzer"], summary["files"], summary["parsed"]) == (ANALYZER, 4, 3)
    assert [w["file"] for w in summary["workflows"]] == sorted(files)
    rows = {w["file"]: w for w in summary["workflows"]}
    assert rows["broken.yml"]["parse_error"] and rows["broken.yml"]["signals"] == 1
    assert rows[".github/workflows/ci.yml"]["permissions"] == "map"
    assert rows[".gitlab-ci.yml"]["jobs"] == 3
    matrix = summary["trigger_matrix"]
    assert matrix["triggers"] == sorted(matrix["triggers"])
    column = matrix["triggers"].index("pull_request_target")
    assert matrix["rows"][".github/workflows/target.yml"][column] is True
    assert matrix["rows"][".github/workflows/ci.yml"][column] is False
    outside = {entry["file"]: entry for entry in summary["outside_startable"]}
    assert outside[".github/workflows/target.yml"]["privileged_triggers"] == ["pull_request_target"]
    assert outside[".github/workflows/ci.yml"]["triggers"] == ["pull_request"]
    assert outside[".gitlab-ci.yml"]["triggers"] == ["merge_request_event"]
    assert "broken.yml" not in outside
    actions = {(a["action"], a["ref"]): a for a in summary["actions"]}
    assert actions[("actions/checkout", "v4")]["count"] == 2
    assert actions[("actions/checkout", "v4")]["files"] == sorted(files)[:2]
    assert actions[("some-org/some-action", SHA)]["pinned"]
    assert summary["pin_summary"] == {"pinned": 1, "unpinned_third_party": 1, "unpinned_first_party": 1}
    assert summary["signals"]["total"] == sum(summary["signals"]["by_kind"].values())
    assert summary["signals"]["total"] == sum(summary["signals"]["by_severity"].values())
    assert summary["skipped"] == [] and summary["truncated"] is False


def test_summary_marks_indirectly_startable_workflows(yaml_path):
    files = {
        "ci.yml": "name: CI\non: pull_request\njobs:\n  a:\n    uses: ./.github/workflows/reusable.yml\n",
        "after.yml": "name: After\non:\n  workflow_run:\n    workflows: [CI]\njobs:\n  a:\n    runs-on: x\n",
        "chained.yml": "on:\n  workflow_run:\n    workflows: [After]\njobs:\n  a:\n    runs-on: x\n",
        "reusable.yml": "on: workflow_call\njobs:\n  a:\n    runs-on: x\n",
        "nightly.yml": "name: Nightly\non: schedule\njobs:\n  a:\n    runs-on: x\n",
        "orphan.yml": "on:\n  workflow_run:\n    workflows: [Nightly]\njobs:\n  a:\n    runs-on: x\n",
    }
    summary = summarize_workflows(files)
    modes = {w["file"]: w["outside_start"] for w in summary["workflows"]}
    assert modes == {"ci.yml": "direct", "after.yml": "indirect", "chained.yml": "indirect",
                     "reusable.yml": "indirect", "nightly.yml": "none", "orphan.yml": "none"}
    via = {entry["file"]: entry["via"] for entry in summary["outside_startable"]}
    assert via == {"after.yml": ["ci.yml"], "chained.yml": ["after.yml"], "ci.yml": [],
                   "reusable.yml": ["ci.yml"]}


def test_summary_long_call_chain_is_followed_in_linear_time(yaml_path):
    count = 150
    files = {}
    for n in range(count):
        trigger = "pull_request" if n == count - 1 else "workflow_call"
        calls = "".join(f"  job{k}:\n    uses: ./.github/workflows/{'w%04d' % (n - 1) if k == 0 else 'none'}.yml\n"
                        for k in range(40))
        files[f".github/workflows/w{n:04d}.yml"] = f"on: {trigger}\njobs:\n{calls}"
    results = []
    elapsed = best_time(lambda: results.append(summarize_workflows(files)))
    summary = results[-1]
    modes = [w["outside_start"] for w in summary["workflows"]]
    assert modes == ["indirect"] * (count - 1) + ["direct"] and elapsed < 2.0
    first = summary["outside_startable"][0]
    assert first["via"] == [".github/workflows/w0001.yml"]


def test_summary_input_validation_and_limits(monkeypatch):
    with pytest.raises(TypeError):
        summarize_workflows([("a.yml", GH_BASIC)])
    assert summarize_workflows({})["workflows"] == []
    odd = summarize_workflows({"none.yml": None, 7: 12, "bytes.yml": GH_BASIC.encode()})
    assert [w["file"] for w in odd["workflows"]] == ["7", "bytes.yml", "none.yml"]
    assert odd["parsed"] == 1
    monkeypatch.setattr(ci, "MAX_FILES", 2)
    capped = summarize_workflows({f"{n}.yml": "on: push\njobs:\n  a: {}\n" for n in "abcd"})
    assert [w["file"] for w in capped["workflows"]] == ["a.yml", "b.yml"]
    assert capped["skipped"] == ["c.yml", "d.yml"] and capped["truncated"] and capped["files"] == 4
    monkeypatch.setattr(ci, "MAX_SUMMARY_CHARS", len(GH_BASIC) + 10)
    budget = summarize_workflows({"a.yml": GH_BASIC, "b.yml": GH_BASIC})
    assert budget["skipped"] == ["b.yml"]


# --- hostile input -----------------------------------------------------------------------

def test_nothing_touches_files_network_or_processes(monkeypatch, yaml_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("side effect attempted")

    files = {"/etc/passwd": GH_BASIC, "../../.gitlab-ci.yml": GL_BASIC,
             "C:\\Windows\\win.ini": gh("      - run: curl https://example.test | sh\n")}
    with monkeypatch.context() as patch:
        patch.setattr(builtins, "open", forbidden)
        patch.setattr(socket, "socket", forbidden)
        patch.setattr(socket, "getaddrinfo", forbidden)
        patch.setattr(subprocess, "Popen", forbidden)
        summary = summarize_workflows(files)
        signals = [analyze_workflow(text, filename=name) for name, text in files.items()]
    assert summary["parsed"] == 3 and all(signals)


def test_deep_nesting_is_rejected_cleanly(yaml_path):
    block = "".join("  " * level + "a:\n" for level in range(MAX_YAML_DEPTH * 4))
    for text in (block, "a: " + "[" * 5000 + "]" * 5000, "a: " + "{b: " * 5000, "- " * 5000 + "x"):
        wf = parse_workflow(text)
        assert "nesting is too deep" in wf.parse_error, text[:20]
        assert kinds(analyze_workflow(wf)) == ["ci.unparsed"]


def test_alias_expansion_is_bounded_by_node_count(yaml_path):
    text = "a: &a [x, x, x, x, x, x, x, x, x, x]\n"
    for prev, name in zip("abcdef", "bcdefg"):
        text += f"{name}: &{name} [" + ", ".join([f"*{prev}"] * 10) + "]\n"
    wf = parse_workflow(text + "on: push\njobs: {}\n")
    assert "too many nodes" in wf.parse_error and wf.jobs == ()


def test_alias_expansion_is_bounded_by_text_size(yaml_path):
    script = "".join(f"  echo line {n} of a long shared script\n" for n in range(3000))
    text = ("shared: &s |\n" + script + "on: push\njobs:\n  j:\n    runs-on: x\n    strategy:\n"
            "      matrix:\n        v: [" + "*s, " * 400 + "x]\n    steps:\n" + "      - run: *s\n" * 400)
    assert len(text) < 200_000
    elapsed = best_time(lambda: parse_workflow(text))
    wf = parse_workflow(text)
    assert "too much text after alias expansion" in wf.parse_error and elapsed < 2.0
    small = "s: &s echo hi\n" + gh("      - run: *s\n      - run: *s\n", on="push")
    assert [step.run for step in parse_workflow(small).jobs[0].steps] == ["echo hi", "echo hi"]


@pytest.mark.parametrize("token", ["& ", "! ", "&a ", "!t "])
def test_long_runs_of_anchor_and_tag_tokens_do_not_recurse(yaml_path, token):
    wf = parse_workflow("on: push\nx: [" + token * 50_000 + "1]\njobs:\n  a:\n    runs-on: x\n")
    assert isinstance(wf, Workflow)
    assert isinstance(analyze_workflow(wf), list)


def test_flow_anchor_and_tag_are_still_read(monkeypatch):
    monkeypatch.setattr(ci, "_yaml", None)
    doc, parser = ci._load_yaml("a: [&x one, !tag two, &y !t three, *x]\nb: !reference [.job, script]\n")
    assert parser == "fallback"
    assert doc == {"a": ["one", "two", "three", "one"], "b": [".job", "script"]}


def test_inherited_sections_cannot_multiply_the_model(yaml_path):
    script = "".join(f"      echo $CI_COMMIT_MESSAGE step {n}; PASSWORD=abc\n" for n in range(2500))
    text = ("default:\n  before_script:\n    - |\n" + script
            + "".join(f"job{n}:\n  script: [make]\n" for n in range(500)))
    assert len(text) < 200_000
    elapsed = best_time(lambda: analyze_workflow(text))
    wf = parse_workflow(text)
    assert wf.truncated and 0 < len(wf.jobs) < 500 and elapsed < 2.0
    assert sum(len(step.run) for job in wf.jobs for step in job.steps) <= MAX_MODEL_CHARS
    assert all(job.id for job in wf.jobs)


def test_signal_count_is_capped(yaml_path):
    steps = "".join(f"      - uses: octo-org/tool-{n}@v1\n" for n in range(MAX_SIGNALS))
    text = "on: push\njobs:\n" + "".join(
        f"  job{n}:\n    runs-on: x\n    steps:\n{steps}" for n in range(3))
    wf = parse_workflow(text)
    assert sum(len(job.steps) for job in wf.jobs) == MAX_SIGNALS * 3
    assert len(analyze_workflow(wf)) == MAX_SIGNALS


def test_very_long_values_are_clipped(yaml_path):
    text = gh(f"      - name: {'n' * 5000}\n        run: echo {'${{ github.head_ref }}' * 3000}\n"
              f"        if: {'x' * 20000}\n")
    wf = parse_workflow(text)
    step = wf.jobs[0].steps[0]
    assert len(step.name) <= ci.MAX_NAME_CHARS and len(step.condition) <= ci.MAX_VALUE_CHARS
    signal = find(analyze_workflow(wf), "gha.expression-in-run")
    assert len(signal.evidence) <= 300 and len(signal.detail["contexts"]) == 1


def test_mutated_workflows_never_raise(yaml_path):
    fragments = ["\n", "  ", ":", "- ", "[", "]", "{", "}", "&a ", "*a", "<<: ", "|", ">", "'", '"',
                 "#", "${{", "}}", "\t", "\x00", "\ud800", "\u2028", "!", "%", "---\n", "\\", ",",
                 "? ", "\r\n", "jobs", "steps", "run", "script", "extends"]
    seeds = [GH_BASIC, GL_BASIC, gh(CHECKOUT_HEAD + "      - run: echo ${{ github.head_ref }} | sh\n")]
    rng = random.Random(20261217)        # fixed seed: the same mutations on every run
    for _ in range(150):
        chars = list(rng.choice(seeds))
        for _ in range(rng.randint(1, 10)):
            at = rng.randrange(len(chars) + 1)
            if rng.random() < 0.6:
                chars[at:at] = list(rng.choice(fragments))
            else:
                del chars[at:at + rng.randint(1, 8)]
        text = "".join(chars)
        wf = parse_workflow(text, filename=".github/workflows/m.yml")
        signals = analyze_workflow(wf)
        json.dumps(wf.to_dict())
        json.dumps([s.to_dict() for s in signals])
        assert all(s.severity in SEVERITIES[:3] for s in signals)
        assert summarize_workflows({"m.yml": text})["files"] == 1


HOSTILE_MEGABYTE = {
    "key runs": "a: " * 333_334,
    "colons": "a:" * 500_000,
    "open braces": "x: " + "{" * 999_997,
    "quotes": "x: '" + "'" * 999_996,
    "unclosed expressions": "x: [" + "${{a, " * 166_000 + "1]",
    "flow items": "x: [" + "a, " * 333_000 + "]",
    "many keys": "".join(f"k{n}: v\n" for n in range(100_000)),
    "binary": bytes(range(256)) * 3907,
    "token prefixes": "x: " + ("ey" + "J" + "a" * 1996 + " ") * 500,
    "steps": "on: [pull_request_target, issue_comment]\njobs:\n  j:\n    runs-on: self-hosted\n    steps:\n"
             + ("      - run: echo ${{ github.event.issue.title }} ${{ secrets.X }} >> $GITHUB_ENV;"
                " curl x | sh; PASSWORD=abcdefgh1; gh pr checkout 1\n") * 7500,
    "one script": "on: issue_comment\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n"
                  + "          echo ${{ github.event.comment.body }} $A | curl x | sh >> $GITHUB_ENV\n" * 12_000,
    "gitlab jobs": "".join(
        f"job{n}:\n  extends: [job{n + 1}, job{n + 2}]\n  script:\n"
        "    - eval \"$CI_COMMIT_REF_NAME $DEPLOY_TOKEN\" | curl x | sh\n"
        "  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n" for n in range(6000)),
}


@pytest.mark.parametrize("shape", sorted(HOSTILE_MEGABYTE))
def test_one_megabyte_of_hostile_input_is_fast(yaml_path, shape):
    text = HOSTILE_MEGABYTE[shape]
    assert 900_000 <= len(text) <= 1_100_000
    results = []

    def run():
        results.append(analyze_workflow(text, filename="hostile.yml"))

    elapsed = best_time(run)
    assert elapsed < 2.0, f"{shape}: {elapsed:.2f}s"
    assert len(results[-1]) <= MAX_SIGNALS
    assert all(s.severity != "high" for s in results[-1])
