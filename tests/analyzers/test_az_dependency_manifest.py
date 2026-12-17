"""Dependency manifest review: parsing per format, signals, redaction, limits, SBOM."""
import ast
import builtins
import inspect
import json
import socket
import subprocess
import time
from datetime import datetime, timezone

import pytest

from raven.analyzers import dependency_manifest as dm
from raven.analyzers.base import Signal, clip
from raven.analyzers.dependency_manifest import (
    ANALYZER,
    CONFUSION_CAUTION,
    ECOSYSTEMS,
    KINDS,
    MAX_MANIFEST_CHARS,
    SCOPES,
    Dependency,
    Manifest,
    ManifestError,
    analyze_manifest,
    classify_version_spec,
    detect_manifest,
    inventory,
    package_url,
    parse_manifest,
    to_cyclonedx,
)

# Fake credentials, always built from pieces and never shaped like a real provider key.
SECRET = "Zq9" + "xK7pLm2" * 5            # 38 characters
LONG_SECRET = "Jw" + "Tk9xQ2" * 120       # 722 characters, the size of a signed token
SRI = "sha512-" + "A" * 86 + "=="
HEX64 = "ab" * 32
COMMIT = "0123456789abcdef" * 2 + "01234567"       # a 40 character commit id


def _dump(manifest, **kwargs) -> str:
    """Everything the module can emit for one manifest, as one string."""
    signals = analyze_manifest(manifest, **kwargs)
    return json.dumps({
        "manifest": manifest.to_dict(),
        "signals": [s.to_dict() for s in signals],
        "inventory": inventory(manifest),
        "sbom": to_cyclonedx(manifest),
    }, sort_keys=True, ensure_ascii=False)


def _deps(manifest) -> dict:
    return {d.name: d for d in manifest.dependencies}


def _kinds(signals) -> list:
    return [s.kind for s in signals]


def _one(signals, kind):
    found = [s for s in signals if s.kind == kind]
    assert len(found) == 1, f"expected exactly one {kind}, got {_kinds(signals)}"
    return found[0]


def _error(text, **kwargs) -> ManifestError:
    with pytest.raises(ManifestError) as caught:
        parse_manifest(text, **kwargs)
    return caught.value


PACKAGE_JSON = """{
  "name": "shop-frontend",
  "version": "2.4.0",
  "dependencies": {
    "left-pad": "1.3.0",
    "lodash": "^4.17.0",
    "anything": "*",
    "moving": "latest",
    "floor": ">=1.0.0"
  },
  "devDependencies": {
    "jest": "*"
  },
  "optionalDependencies": {
    "fsevents": "~2.3.0"
  },
  "peerDependencies": {
    "react": "17.x"
  },
  "scripts": {
    "test": "jest",
    "postinstall": "node scripts/build.js"
  }
}
"""

REQUIREMENTS = """# pinned for production
requests==2.31.0
flask>=2.0  # web framework
django
numpy[extra1,extra2]>=1.20,<2 ; python_version >= "3.8"
compat~=1.2
this line is not a requirement !!
split \\
  ==1.0
"""

GO_MOD = """module example.com/acme/app

go 1.21

require (
\tgithub.com/pkg/errors v0.9.1
\tgolang.org/x/text v0.3.0 // indirect
)
require github.com/a/b v1.0.0
replace github.com/pkg/errors => ../errors
replace golang.org/x/text v0.3.0 => github.com/fork/text v0.3.1
exclude github.com/x/y v1.0.0
retract v1.0.1
"""

POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.example.boot</groupId><artifactId>starter-parent</artifactId><version>3.1.0</version></parent>
  <groupId>com.acme</groupId><artifactId>app</artifactId><version>1.0-SNAPSHOT</version>
  <properties><jackson.version>2.15.0</jackson.version></properties>
  <repositories>
    <repository><id>corp</id><url>http://nexus.corp.example/repo</url></repository>
    <repository><id>jc</id><url>https://jcenter.bintray.com/</url></repository>
  </repositories>
  <dependencyManagement><dependencies>
    <dependency><groupId>g</groupId><artifactId>managed</artifactId><version>9.9</version></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${jackson.version}</version></dependency>
    <dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency>
    <dependency><groupId>g</groupId><artifactId>moving</artifactId><version>LATEST</version></dependency>
    <dependency><groupId>g</groupId><artifactId>bounded</artifactId><version>[1.0,2.0)</version></dependency>
    <dependency><groupId>g</groupId><artifactId>unknown</artifactId><version>${not.defined}</version></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13</version><scope>test</scope></dependency>
    <dependency><groupId>g</groupId><artifactId>provided-api</artifactId><version>1</version><scope>provided</scope></dependency>
  </dependencies>
  <build><plugins><plugin><artifactId>maven-compiler-plugin</artifactId><version>3.11.0</version></plugin></plugins></build>
</project>"""

GEMFILE_LOCK = """GIT
  remote: https://github.com/o/r.git
  revision: %s
  specs:
    gitgem (0.1.0)

PATH
  remote: ../local
  specs:
    localgem (0.0.1)

GEM
  remote: https://rubygems.org/
  specs:
    rails (7.0.4)
      actionpack (= 7.0.4)
    actionpack (7.0.4)
    nokogiri (1.15.4-x86_64-linux)

PLATFORMS
  ruby

DEPENDENCIES
  rails (~> 7.0)
  gitgem!
  localgem!
  ghost

BUNDLED WITH
   1.17.3
""" % COMMIT


def _lock_v3() -> str:
    return json.dumps({
        "name": "app", "version": "1.0.0", "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "dependencies": {"lodash": "^4.17.0", "never-locked": "^1"},
                 "devDependencies": {"jest": "^29"}},
            "node_modules/lodash": {
                "version": "4.17.21", "integrity": SRI,
                "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
            "node_modules/jest": {
                "version": "29.0.0", "dev": True,
                "resolved": "https://registry.npmjs.org/jest/-/jest-29.0.0.tgz"},
            "node_modules/@acme/ui": {
                "version": "2.0.0", "integrity": SRI, "hasInstallScript": True,
                "resolved": "https://npm.corp.example/@acme/ui/-/ui-2.0.0.tgz"},
            "node_modules/a/node_modules/lodash": {
                "version": "3.0.0", "integrity": SRI,
                "resolved": "https://registry.npmjs.org/lodash/-/lodash-3.0.0.tgz"},
            "node_modules/b/node_modules/lodash": {
                "version": "2.0.0", "integrity": SRI,
                "resolved": "https://registry.npmjs.org/lodash/-/lodash-2.0.0.tgz"},
            "packages/local": {"version": "0.0.1"},
            "node_modules/local": {"resolved": "packages/local", "link": True},
        },
    }, indent=2)


# ---------------------------------------------------------------- public surface

def test_public_names_exist_and_constants_are_consistent():
    for name in dm.__all__:
        assert hasattr(dm, name), name
    assert ANALYZER == "dependency_manifest"
    assert set(ECOSYSTEMS) == {"npm", "pypi", "golang", "maven", "gem", "composer", "cargo", "nuget"}
    assert SCOPES == ("runtime", "dev", "optional", "peer")
    assert "package.json" in KINDS and "requirements.txt" in KINDS and "go.mod" in KINDS
    assert len(KINDS) == len(set(KINDS))


def test_module_imports_only_pure_standard_library_modules():
    tree = ast.parse(inspect.getsource(dm))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "base64", "binascii", "datetime", "json", "re", "tomllib",
                        "dataclasses", "typing", "urllib", "xml", "raven"}
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"open", "eval", "exec", "compile", "__import__", "input"}


def test_source_has_no_leftover_scaffolding_markers():
    source = inspect.getsource(dm)
    for marker in ("@@" + "APPEND" + "@@", "TO" + "DO", "FIX" + "ME"):
        assert marker not in source


# ---------------------------------------------------------------- detection

@pytest.mark.parametrize("filename, kind", [
    ("package.json", "package.json"),
    ("https://target.example/static/package.json?v=3#top", "package.json"),
    ("C:\\src\\app\\Gemfile.lock", "Gemfile.lock"),
    ("npm-shrinkwrap.json", "package-lock.json"),
    ("PNPM-LOCK.YAML", "pnpm-lock.yaml"),
    (".npmrc", ".npmrc"),
    ("requirements-dev.txt", "requirements.txt"),
    ("requirements/prod.txt", "requirements.txt"),
    ("constraints.txt", "requirements.txt"),
    ("module/pom.xml", "pom.xml"),
    ("lib-1.0.pom", "pom.xml"),
    ("app/build.gradle.kts", "build.gradle"),
    ("Web.csproj", "csproj"),
    ("Directory.Packages.props", "csproj"),
    ("go.mod", "go.mod"),
    ("Cargo.lock", "Cargo.lock"),
])
def test_detect_by_file_name(filename, kind):
    assert detect_manifest(filename) == kind


@pytest.mark.parametrize("filename", ["", None, 5, "notes.txt", "README.md", "data.json"])
def test_detect_unknown_names_without_text_is_none(filename):
    assert detect_manifest(filename) is None


@pytest.mark.parametrize("text, kind", [
    ('{"lockfileVersion": 3, "packages": {}}', "package-lock.json"),
    ('{"dependencies": {"a": "1.0.0"}}', "package.json"),
    ('{"_meta": {"pipfile-spec": 6}, "default": {}}', "Pipfile.lock"),
    ('{"content-hash": "x", "packages": []}', "composer.lock"),
    ('{"require": {"a/b": "1.0"}}', "composer.json"),
    ("<project><modelVersion>4.0.0</modelVersion></project>", "pom.xml"),
    ('<packages><package id="A" version="1" /></packages>', "packages.config"),
    ('<Project Sdk="Microsoft.NET.Sdk"></Project>', "csproj"),
    ("# yarn lockfile v1\n\na@^1:\n  version \"1.0.0\"\n", "yarn.lock"),
    ("lockfileVersion: '6.0'\npackages:\n", "pnpm-lock.yaml"),
    ('[[package]]\nname = "a"\nversion = "1"\nchecksum = "x"\n', "Cargo.lock"),
    ('[[package]]\nname = "a"\nversion = "1"\n', "poetry.lock"),
    ("module example.com/x\n\ngo 1.21\n", "go.mod"),
    ("GEM\n  specs:\n", "Gemfile.lock"),
    ('[project]\nname = "x"\n', "pyproject.toml"),
    ('[package]\nname = "x"\n', "Cargo.toml"),
    ("dependencies {\n  implementation 'a:b:1'\n}\n", "build.gradle"),
    ("registry=https://registry.npmjs.org/\n", ".npmrc"),
])
def test_detect_by_content_sniffing(text, kind):
    assert detect_manifest("download.bin", text) == kind
    assert detect_manifest("", text.encode("utf-8")) == kind


def test_detect_requirements_has_no_content_signature():
    assert detect_manifest("", "requests==2.31.0\nflask>=2\n") is None


def test_file_name_wins_over_content():
    assert detect_manifest("go.mod", '{"dependencies": {}}') == "go.mod"


# ---------------------------------------------------------------- input errors and limits

@pytest.mark.parametrize("value", [None, 5, 1.5, ["a==1"], {"a": 1}])
def test_parse_rejects_non_text_input(value):
    assert _error(value, kind="requirements.txt").code == "type"


def test_parse_rejects_oversized_text_and_bytes():
    assert _error("a" * (MAX_MANIFEST_CHARS + 1), kind="requirements.txt").code == "too-large"
    # Multi-byte text shrinks when decoded; the raw size still decides.
    raw = ("\u00e9" * (MAX_MANIFEST_CHARS // 2 + 10)).encode("utf-8")
    assert len(raw) > MAX_MANIFEST_CHARS
    assert _error(raw, kind="requirements.txt").code == "too-large"


def test_parse_accepts_text_of_exactly_the_limit():
    manifest = parse_manifest("#" + "a" * (MAX_MANIFEST_CHARS - 1), kind="requirements.txt")
    assert manifest.dependencies == ()


@pytest.mark.parametrize("kwargs", [
    {}, {"filename": "notes.txt"}, {"kind": "Makefile"}, {"kind": ["package.json"]},
    {"kind": {"a": 1}}, {"kind": 7},
])
def test_parse_unknown_kind_is_a_manifest_error(kwargs):
    assert _error("requests==2.31.0\n", **kwargs).code == "unknown-kind"


@pytest.mark.parametrize("kind, text", [
    ("package.json", "{not json"),
    ("package.json", "[1, 2, 3]"),
    ("package.json", '"just a string"'),
    pytest.param("package.json", '{"a":' * 100_000 + "1" + "}" * 100_000, id="deep-json"),
    ("package-lock.json", '{"lockfileVersion": '),
    ("composer.json", ""),
    ("pyproject.toml", "[project\nname = "),
    pytest.param("Cargo.toml", "a = " + "[" * 5000, id="deep-toml"),
    ("poetry.lock", "= = ="),
    ("pom.xml", "<project><dependencies></project>"),
    ("pom.xml", ""),
    ("packages.config", "not xml at all"),
    ("csproj", "<Project>\x00</Project>"),
])
def test_malformed_structured_input_raises_manifest_error(kind, text):
    assert _error(text, kind=kind).code == "malformed"


@pytest.mark.parametrize("text", [
    '<!DOCTYPE project [<!ENTITY x "expanded">]><project><name>&x;</name></project>',
    '<!DOCTYPE project SYSTEM "http://198.51.100.7/evil.dtd"><project/>',
    '<!doctype project><project/>',
    '<!-- <!ENTITY x SYSTEM "file:///etc/hostname"> --><project/>',
])
def test_xml_doctype_and_entity_declarations_are_rejected(text):
    assert _error(text, kind="pom.xml").code == "doctype"


def test_xml_undeclared_entity_is_not_expanded():
    assert _error("<project><name>&xxe;</name></project>", kind="pom.xml").code == "malformed"


def test_xml_structure_limits_are_enforced():
    deep = "<a>" * (dm.MAX_DEPTH + 5) + "</a>" * (dm.MAX_DEPTH + 5)
    assert _error(deep, kind="pom.xml").code == "limit"
    attrs = " ".join('a%d="1"' % i for i in range(dm.MAX_XML_ATTRS + 1))
    assert _error("<project %s/>" % attrs, kind="pom.xml").code == "limit"


def test_xml_element_count_limit(monkeypatch):
    monkeypatch.setattr(dm, "MAX_XML_NODES", 50)
    assert _error("<project>" + "<a/>" * 60 + "</project>", kind="pom.xml").code == "limit"


@pytest.mark.parametrize("kind, text", [
    ("pom.xml", "<packages/>"),
    ("packages.config", "<project/>"),
    ("csproj", "<project/>"),
])
def test_xml_unexpected_root_element(kind, text):
    assert _error(text, kind=kind).code == "unexpected-root"


def test_byte_order_mark_and_bytes_input_are_accepted():
    text = "\ufeff" + '{"name": "bom", "dependencies": {"a": "1.0.0"}}'
    manifest = parse_manifest(text.encode("utf-8"), filename="package.json")
    assert manifest.name == "bom"
    assert _deps(manifest)["a"].resolved_version == "1.0.0"
    assert detect_manifest("", text) == "package.json"


def test_invalid_utf8_bytes_do_not_crash():
    manifest = parse_manifest(b"requests==2.31.0\n\xff\xfe\xfd==1\nflask==2.0\n",
                              kind="requirements.txt")
    assert [d.name for d in manifest.dependencies] == ["requests", "flask"]


def test_line_count_limit_is_noted(monkeypatch):
    monkeypatch.setattr(dm, "MAX_LINES", 3)
    manifest = parse_manifest("a==1\nb==1\nc==1\nd==1\ne==1\n", kind="requirements.txt")
    assert [d.name for d in manifest.dependencies] == ["a", "b", "c"]
    assert any("first 3 lines" in note for note in manifest.notes)


def test_dependency_count_limit_is_noted(monkeypatch):
    monkeypatch.setattr(dm, "MAX_DEPENDENCIES", 4)
    text = "".join("p%d==1.0\n" % i for i in range(10))
    manifest = parse_manifest(text, kind="requirements.txt")
    assert len(manifest.dependencies) == 4
    assert any("first 4 dependencies" in note for note in manifest.notes)


# ---------------------------------------------------------------- npm: package.json

def test_package_json_sections_scopes_and_pins():
    manifest = parse_manifest(PACKAGE_JSON, filename="package.json")
    assert (manifest.kind, manifest.ecosystem, manifest.is_lock) == ("package.json", "npm", False)
    assert (manifest.name, manifest.version) == ("shop-frontend", "2.4.0")
    deps = _deps(manifest)
    assert deps["left-pad"].resolved_version == "1.3.0"
    assert deps["lodash"].resolved_version == "" and deps["lodash"].version_spec == "^4.17.0"
    assert {name: d.scope for name, d in deps.items()} == {
        "left-pad": "runtime", "lodash": "runtime", "anything": "runtime", "moving": "runtime",
        "floor": "runtime", "jest": "dev", "fsevents": "optional", "react": "peer"}
    assert all(d.direct is True and d.ecosystem == "npm" for d in deps.values())


def test_package_json_line_numbers_follow_the_text():
    deps = _deps(parse_manifest(PACKAGE_JSON, filename="package.json"))
    assert deps["left-pad"].line == 5
    assert deps["jest"].line == 12
    assert deps["react"].line == 18


def test_package_json_non_registry_sources():
    text = json.dumps({"dependencies": {
        "g": "git+https://github.com/o/r.git#" + COMMIT[:10],
        "t": "http://downloads.example.com/t-1.0.0.tgz",
        "f": "file:../local",
        "s": "owner/repo",
        "plain": "1.0.0",
    }})
    deps = _deps(parse_manifest(text, kind="package.json"))
    assert deps["g"].source.startswith("git+https://github.com/o/r.git")
    assert deps["t"].source == "http://downloads.example.com/t-1.0.0.tgz"
    assert deps["f"].source == "file:../local"
    assert deps["s"].source == "github:owner/repo"
    assert deps["plain"].source is None


def test_package_json_alias_names_the_real_package():
    text = json.dumps({"dependencies": {"my-alias": "npm:lodash@^4.17.0",
                                        "scoped-alias": "npm:@acme/core@2.0.0"}})
    manifest = parse_manifest(text, kind="package.json")
    assert [d.name for d in manifest.dependencies] == ["lodash", "@acme/core"]
    assert manifest.dependencies[1].resolved_version == "2.0.0"
    assert manifest.dependencies[0].version_spec == "npm:lodash@^4.17.0"


def test_npm_protocol_with_a_plain_range_is_not_an_alias():
    # "npm:1.2.3" is the npm protocol in front of a version, the key stays the package name.
    text = json.dumps({"dependencies": {"exact": "npm:1.2.3", "caret": "npm:^1.0.0",
                                        "tilde": "npm:~1.2.3", "tag": "npm:latest"}})
    deps = _deps(parse_manifest(text, kind="package.json"))
    assert set(deps) == {"exact", "caret", "tilde", "tag"}
    assert deps["exact"].resolved_version == "1.2.3"
    assert classify_version_spec("npm:1.2.3", "npm") == "pinned"
    assert classify_version_spec("npm:~1.2.3", "npm") == "range"
    assert classify_version_spec("npm:latest", "npm") == "unbounded"


def test_package_json_install_scripts_are_inventoried_not_other_scripts():
    text = json.dumps({"scripts": {"test": "jest", "build": "tsc", "preinstall": "node pre.js",
                                   "postinstall": "node post.js", "prepare": "husky install"},
                       "publishConfig": {"registry": "https://npm.corp.example/"},
                       "workspaces": ["packages/*"]}, indent=1)
    manifest = parse_manifest(text, kind="package.json")
    assert [s.name for s in manifest.scripts] == ["preinstall", "postinstall", "prepare"]
    assert manifest.scripts[1].command == "node post.js"
    assert [(r.kind, r.host) for r in manifest.registries] == [("publish", "npm.corp.example")]
    assert "workspaces" in manifest.flags


@pytest.mark.parametrize("document", [
    {"dependencies": ["a", "b"]},
    {"dependencies": {"a": 5, "b": None, "c": ["1"], "d": {"x": 1}, "": "1.0.0"}},
    {"dependencies": "lodash", "scripts": ["x"], "publishConfig": 7, "name": {"a": 1}},
    {"scripts": {"postinstall": 5, "preinstall": None}},
])
def test_package_json_wrong_types_give_a_clean_result(document):
    manifest = parse_manifest(json.dumps(document), kind="package.json")
    assert isinstance(manifest, Manifest)
    assert manifest.scripts == ()
    json.dumps(_dump(manifest))


# ---------------------------------------------------------------- npm: lock files and .npmrc

def test_package_lock_v3_entries():
    manifest = parse_manifest(_lock_v3(), filename="package-lock.json")
    assert manifest.is_lock and manifest.format_version == "3"
    assert manifest.declared == ("lodash", "never-locked", "jest")
    entries = [(d.name, d.resolved_version, d.scope, d.direct) for d in manifest.dependencies]
    assert ("lodash", "4.17.21", "runtime", True) in entries
    assert ("lodash", "3.0.0", "runtime", False) in entries
    assert ("jest", "29.0.0", "dev", True) in entries
    assert ("@acme/ui", "2.0.0", "runtime", False) in entries
    assert _deps(manifest)["local"].source == "link:packages/local"
    assert manifest.install_script_packages == ("@acme/ui@2.0.0",)
    assert manifest.integrity_checked == 5
    assert manifest.integrity_missing == ("jest@29.0.0",)
    assert any("workspace package" in note for note in manifest.notes)


def test_package_lock_v3_signals():
    signals = analyze_manifest(parse_manifest(_lock_v3(), filename="package-lock.json"))
    assert _one(signals, "deps.lock-integrity-missing").detail["packages"]["items"] == ["jest@29.0.0"]
    assert _one(signals, "deps.lock-mismatch").detail["absent"]["items"] == ["never-locked"]
    duplicate = _one(signals, "deps.duplicate-versions")
    assert duplicate.detail["packages"]["items"] == [
        {"name": "lodash", "versions": ["2.0.0", "3.0.0", "4.17.21"]}]
    scripts = _one(signals, "deps.install-script-packages")
    assert scripts.severity == "info" and "@acme/ui@2.0.0" in scripts.evidence
    assert _one(signals, "deps.private-registry").detail["hosts"][0]["host"] == "npm.corp.example"


def test_package_lock_v1_tree_is_walked_and_reported_as_old_format():
    text = json.dumps({"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
              "dependencies": {"b": {"version": "github:o/r#abc1234"}}}}}, indent=1)
    manifest = parse_manifest(text, filename="npm-shrinkwrap.json")
    deps = _deps(manifest)
    assert deps["a"].resolved_version == "1.0.0" and deps["a"].direct is None
    assert deps["b"].source == "github:o/r#abc1234" and deps["b"].resolved_version == ""
    old = _one(analyze_manifest(manifest), "deps.lock-format-old")
    assert old.severity == "info" and "lockfileVersion 1" in old.title


def test_package_lock_v1_deep_nesting_is_bounded():
    document: dict = {"lockfileVersion": 1}
    cursor = document
    for _ in range(200):
        cursor["dependencies"] = {"n": {"version": "1.0.0"}}
        cursor = cursor["dependencies"]["n"]
    manifest = parse_manifest(json.dumps(document), kind="package-lock.json")
    assert len(manifest.dependencies) == dm.MAX_DEPTH


def test_yarn_v1_lock():
    text = (
        "# yarn lockfile v1\n\n\n"
        '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n'
        '  version "7.2.0"\n'
        '  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.2.0.tgz#abcdef"\n'
        "  integrity sha512-AAAA\n"
        "  dependencies:\n"
        '    lodash "^4.17.0"\n\n'
        "lodash@^4.17.0:\n"
        '  version "4.17.21"\n'
        '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"\n\n'
        '"alias@npm:real@^1.0.0":\n'
        '  version "1.0.0"\n'
        '  resolved "https://registry.yarnpkg.com/real/-/real-1.0.0.tgz"\n'
        "  integrity sha512-BBBB\n"
    )
    manifest = parse_manifest(text, filename="yarn.lock")
    assert manifest.format_version == "1"
    assert [d.name for d in manifest.dependencies] == ["@babel/core", "lodash", "real"]
    core = manifest.dependencies[0]
    assert (core.version_spec, core.resolved_version, core.integrity, core.line) == (
        "^7.0.0, ^7.1.0", "7.2.0", "sha512-AAAA", 4)
    assert manifest.integrity_missing == ("lodash@4.17.21",)


def test_yarn_berry_lock_keeps_package_names():
    text = (
        "__metadata:\n  version: 6\n  cacheKey: 8\n\n"
        '"lodash@npm:^4.17.0, lodash@npm:^4.17.20":\n'
        "  version: 4.17.21\n"
        '  resolution: "lodash@npm:4.17.21"\n'
        "  checksum: abcdef\n  linkType: hard\n\n"
        '"exact@npm:1.2.3":\n'
        "  version: 1.2.3\n"
        '  resolution: "exact@npm:1.2.3"\n'
        "  linkType: hard\n\n"
        '"app@workspace:.":\n'
        "  version: 0.0.0-use.local\n"
        '  resolution: "app@workspace:."\n'
        "  linkType: soft\n"
    )
    manifest = parse_manifest(text, filename="yarn.lock")
    assert manifest.format_version == "berry-6"
    assert [d.name for d in manifest.dependencies] == ["lodash", "exact", "app"]
    assert manifest.dependencies[0].version_spec == "^4.17.0, ^4.17.20"
    assert manifest.dependencies[1].resolved_version == "1.2.3"
    assert manifest.dependencies[2].source == "workspace:."
    assert manifest.integrity_missing == ("exact@1.2.3",)


def test_pnpm_lock_v6_and_v5_keys():
    v6 = (
        "lockfileVersion: '6.0'\n\n"
        "dependencies:\n  lodash:\n    specifier: ^4.17.0\n    version: 4.17.21\n"
        "  local:\n    specifier: workspace:*\n    version: link:../local\n\n"
        "devDependencies:\n  jest:\n    specifier: ^29\n    version: 29.0.0(typescript@5.0.0)\n\n"
        "packages:\n\n"
        "  /lodash@4.17.21:\n    resolution: {integrity: sha512-AAAA}\n    dev: false\n\n"
        "  /jest@29.0.0(typescript@5.0.0):\n    resolution: {integrity: sha512-BBBB}\n"
        "    requiresBuild: true\n    dev: true\n\n"
        "  /@acme/ui@1.0.0:\n    resolution: {tarball: https://npm.corp.example/ui.tgz}\n"
    )
    manifest = parse_manifest(v6, filename="pnpm-lock.yaml")
    deps = _deps(manifest)
    assert manifest.format_version == "6.0"
    assert (deps["lodash"].resolved_version, deps["lodash"].direct) == ("4.17.21", True)
    assert (deps["jest"].scope, deps["jest"].direct) == ("dev", True)
    assert deps["local"].source == "link:../local"
    assert deps["@acme/ui"].source == "https://npm.corp.example/ui.tgz"
    assert manifest.install_script_packages == ("jest@29.0.0",)
    assert manifest.integrity_missing == ("@acme/ui@1.0.0",)
    v5 = ("lockfileVersion: 5.4\nspecifiers:\n  lodash: ^4.17.0\ndependencies:\n  lodash: 4.17.21\n"
          "packages:\n  /lodash/4.17.21:\n    resolution: {integrity: sha512-AAAA}\n"
          "  /@babel/core/7.0.0_abc:\n    resolution: {integrity: sha512-AAAA}\n")
    old = _deps(parse_manifest(v5, filename="pnpm-lock.yaml"))
    assert (old["lodash"].version_spec, old["lodash"].resolved_version) == ("^4.17.0", "4.17.21")
    assert old["@babel/core"].resolved_version == "7.0.0"


def test_npmrc_registry_overrides():
    text = ("; team settings\nregistry=https://npm.corp.example/\n"
            "@acme:registry=https://npm.pkg.example.com/\nstrict-ssl=false\nalways-auth=true\n")
    manifest = parse_manifest(text, filename=".npmrc")
    assert [(r.kind, r.name, r.host, r.line) for r in manifest.registries] == [
        ("index", "", "npm.corp.example", 2), ("scope-registry", "@acme", "npm.pkg.example.com", 3)]
    assert manifest.default_registry is False
    assert manifest.flags == ("strict-ssl-disabled",)
    signals = analyze_manifest(manifest)
    assert _one(signals, "deps.tls-verification-disabled").severity == "low"
    names = _one(signals, "deps.private-looking-names")
    assert names.detail["candidates"][0]["name"] == "@acme/*"
    assert "only non-default package indexes" in names.title


def test_npmrc_without_registry_keeps_the_default():
    assert parse_manifest("save-exact=true\n", kind=".npmrc").default_registry is True


# ---------------------------------------------------------------- Python

def test_requirements_pins_ranges_markers_and_skipped_lines():
    manifest = parse_manifest(REQUIREMENTS, filename="requirements.txt")
    deps = _deps(manifest)
    assert list(deps) == ["requests", "flask", "django", "numpy", "compat", "split"]
    assert (deps["requests"].version_spec, deps["requests"].resolved_version) == ("==2.31.0", "2.31.0")
    assert deps["flask"].version_spec == ">=2.0"
    assert deps["django"].version_spec == ""
    assert deps["numpy"].version_spec == ">=1.20,<2"
    assert deps["numpy"].marker == 'python_version >= "3.8"'
    assert (deps["split"].resolved_version, deps["split"].line) == ("1.0", 8)
    assert deps["requests"].line == 2 and deps["requests"].direct is None
    assert manifest.notes == ("1 entries could not be read and were skipped",)
    assert manifest.default_registry is True


def test_requirements_options_indexes_and_includes():
    text = ("--index-url https://pypi.corp.example/simple\n"
            "--extra-index-url=https://mirror.corp.example/simple\n"
            "-f https://downloads.corp.example/wheels\n"
            "--trusted-host pypi.corp.example\n"
            "-r base.txt\n-c /etc/constraints.txt\n--pre\n--no-binary :all:\n"
            "requests==2.31.0\n")
    manifest = parse_manifest(text, filename="requirements.txt")
    assert [(r.kind, r.host, r.line) for r in manifest.registries] == [
        ("index", "pypi.corp.example", 1), ("extra-index", "mirror.corp.example", 2),
        ("find-links", "downloads.corp.example", 3)]
    assert [(d.kind, d.subject, d.line) for d in manifest.directives] == [
        ("include", "base.txt", 5), ("constraint", "/etc/constraints.txt", 6)]
    assert set(manifest.flags) == {"trusted-host:pypi.corp.example", "pre"}
    assert "option --no-binary" in manifest.notes
    assert manifest.default_registry is False


@pytest.mark.parametrize("text, expected", [
    ("requests==1\n", True),
    ("--no-index\nrequests==1\n", False),
    ("--extra-index-url https://pypi.corp.example/simple\nrequests==1\n", True),
    ("--index-url https://pypi.corp.example/simple\nrequests==1\n", False),
    ("-i https://pypi.org/simple\n--extra-index-url https://pypi.corp.example/s\nrequests==1\n", True),
])
def test_requirements_default_registry(text, expected):
    assert parse_manifest(text, kind="requirements.txt").default_registry is expected


def test_requirements_hash_checking_expects_a_hash_on_every_line():
    text = ("requests==2.31.0 --hash=sha256:%s \\\n    --hash=sha256:%s\n"
            "flask==2.0.1\n" % (HEX64, "cd" * 32))
    manifest = parse_manifest(text, filename="requirements.txt")
    assert _deps(manifest)["requests"].integrity == "sha256:" + HEX64
    assert manifest.integrity_checked == 2
    assert manifest.integrity_missing == ("flask==2.0.1",)
    signal = _one(analyze_manifest(manifest), "deps.lock-integrity-missing")
    assert "1 of 2 requirements in a hash-checked file" in signal.title
    # Without any hash in the file nothing is expected.
    plain = parse_manifest("requests==2.31.0\nflask==2.0.1\n", kind="requirements.txt")
    assert plain.integrity_checked == 0 and plain.integrity_missing == ()
    flagged = parse_manifest("--require-hashes\nflask==2.0.1\n", kind="requirements.txt")
    assert flagged.integrity_missing == ("flask==2.0.1",)


def test_requirements_direct_references():
    text = ("-e git+https://github.com/org/repo.git@main#egg=repo\n"
            "git+ssh://git@github.com/org/priv.git@%s\n"
            "pkg @ https://files.example.com/pkg-1.0-py3-none-any.whl\n"
            "./vendor/localpkg\n"
            "https://files.example.com/dist/thing-2.1.tar.gz\n"
            "https://files.example.com\n" % COMMIT)
    manifest = parse_manifest(text, filename="requirements.txt")
    found = {d.name: d.source for d in manifest.dependencies}
    assert found == {
        "repo": "git+https://github.com/org/repo.git@main#egg=repo",
        "priv": "git+ssh://git@github.com/org/priv.git@" + COMMIT,
        "pkg": "https://files.example.com/pkg-1.0-py3-none-any.whl",
        "localpkg": "./vendor/localpkg",
        "thing": "https://files.example.com/dist/thing-2.1.tar.gz",
        "(unnamed)": "https://files.example.com",
    }
    git = _one(analyze_manifest(manifest), "deps.source-git")
    assert git.detail["dependencies"]["count"] == 2
    assert git.detail["not_pinned_to_commit"]["items"] == ["repo"]


@pytest.mark.parametrize("filename, scope", [
    ("requirements.txt", "runtime"), ("requirements-dev.txt", "dev"),
    ("requirements/test.txt", "dev"), ("requirements-prod.txt", "runtime"),
    ("docs-requirements.txt", "dev"),
])
def test_requirements_scope_comes_from_the_file_name(filename, scope):
    manifest = parse_manifest("pytest==7.0\n", filename=filename)
    assert manifest.dependencies[0].scope == scope


def test_pipfile_lock():
    text = json.dumps({
        "_meta": {"pipfile-spec": 6, "sources": [
            {"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True},
            {"name": "corp", "url": "http://pypi.corp.example/simple", "verify_ssl": False}]},
        "default": {
            "requests": {"version": "==2.31.0", "hashes": ["sha256:" + HEX64], "index": "pypi"},
            "acme-core": {"version": "==1.0", "index": "corp"},
            "gitpkg": {"git": "https://github.com/o/r.git", "ref": "abc1234abc"}},
        "develop": {"pytest": {"version": "==7.0", "hashes": []}},
    }, indent=1)
    manifest = parse_manifest(text, filename="Pipfile.lock")
    deps = _deps(manifest)
    assert manifest.format_version == "6"
    assert deps["requests"].resolved_version == "2.31.0"
    assert deps["acme-core"].source == "http://pypi.corp.example/simple"
    assert deps["gitpkg"].source == "https://github.com/o/r.git@abc1234abc"
    assert deps["pytest"].scope == "dev"
    assert manifest.integrity_missing == ("acme-core==1.0", "pytest==7.0")
    assert "verify-ssl-disabled:corp" in manifest.flags
    signals = analyze_manifest(manifest)
    assert _one(signals, "deps.registry-http").severity == "medium"
    candidate = _one(signals, "deps.confusion-candidate")
    assert [c["name"] for c in candidate.detail["candidates"]] == ["acme-core"]


def test_pyproject_pep621_and_poetry_tables():
    text = '''[project]
name = "app"
version = "1.0"
dependencies = ["requests>=2", "flask==2.0.1", "tool @ git+https://github.com/acme/tool.git@main", "not valid !!"]
[project.optional-dependencies]
docs = ["sphinx"]
[build-system]
requires = ["setuptools>=61"]
[dependency-groups]
test = ["coverage", {include-group = "docs"}]
[tool.poetry.dependencies]
python = "^3.9"
django = "^4.0"
pinned = "1.2.3"
gitdep = {git = "https://github.com/o/r.git", rev = "abc1234"}
pathdep = {path = "../x"}
fromcorp = {version = "*", source = "corp"}
[tool.poetry.group.dev.dependencies]
black = "*"
[[tool.poetry.source]]
name = "corp"
url = "https://pypi.corp.example/simple"
priority = "supplemental"
'''
    manifest = parse_manifest(text, filename="pyproject.toml")
    deps = _deps(manifest)
    assert (manifest.name, manifest.version) == ("app", "1.0")
    assert "python" not in deps
    assert deps["flask"].resolved_version == "2.0.1"
    assert deps["tool"].source == "git+https://github.com/acme/tool.git@main"
    assert deps["sphinx"].scope == "optional"
    assert deps["setuptools"].scope == "dev" and deps["coverage"].scope == "dev"
    assert deps["pinned"].resolved_version == "1.2.3"
    assert deps["gitdep"].source == "https://github.com/o/r.git@abc1234"
    assert deps["pathdep"].source == "../x"
    assert deps["fromcorp"].source == "https://pypi.corp.example/simple"
    assert deps["black"].scope == "dev"
    assert manifest.default_registry is True
    assert [(r.name, r.host) for r in manifest.registries] == [("corp", "pypi.corp.example")]
    assert manifest.notes == ("1 entries could not be read and were skipped",)


def test_poetry_lock():
    text = '''[[package]]
name = "requests"
version = "2.31.0"
files = [{file = "requests-2.31.0-py3-none-any.whl", hash = "sha256:%s"}]

[[package]]
name = "acme-core"
version = "1.0"
category = "dev"
[package.source]
type = "legacy"
url = "https://pypi.corp.example/simple"
reference = "corp"

[[package]]
name = "g"
version = "0.1"
[package.source]
type = "git"
url = "https://github.com/o/r.git"
resolved_reference = "%s"

[metadata]
lock-version = "1.1"
''' % (HEX64, COMMIT)
    manifest = parse_manifest(text, filename="poetry.lock")
    deps = _deps(manifest)
    assert manifest.format_version == "1.1"
    assert (deps["requests"].integrity, deps["requests"].line) == ("sha256:" + HEX64, 1)
    assert (deps["acme-core"].scope, deps["acme-core"].line) == ("dev", 6)
    assert deps["g"].source == "https://github.com/o/r.git@" + COMMIT
    assert manifest.integrity_missing == ("acme-core@1.0",)
    assert "deps.lock-format-old" in _kinds(analyze_manifest(manifest))


# ---------------------------------------------------------------- Go

def test_go_mod_requires_replaces_and_directives():
    manifest = parse_manifest(GO_MOD, filename="go.mod")
    assert manifest.name == "example.com/acme/app"
    assert manifest.format_version == "go 1.21"
    found = [(d.name, d.resolved_version, d.direct, d.source, d.line) for d in manifest.dependencies]
    assert found == [
        ("github.com/pkg/errors", "v0.9.1", True, "../errors", 6),
        ("golang.org/x/text", "v0.3.0", False, "github.com/fork/text@v0.3.1", 7),
        ("github.com/a/b", "v1.0.0", True, None, 9),
    ]
    assert [(d.kind, d.subject, d.target) for d in manifest.directives] == [
        ("replace", "github.com/pkg/errors", "../errors"),
        ("replace", "golang.org/x/text v0.3.0", "github.com/fork/text v0.3.1"),
        ("exclude", "github.com/x/y v1.0.0", ""),
        ("retract", "v1.0.1", ""),
    ]
    signals = analyze_manifest(manifest)
    replaced = _one(signals, "deps.replace-directive")
    assert replaced.severity == "info" and replaced.detail["directives"]["count"] == 2
    assert _one(signals, "deps.source-path").location == "go.mod:6"
    # Exact versions in go.mod are never reported as ranges.
    assert not [k for k in _kinds(signals) if k.startswith("deps.version-")]


def test_go_mod_tab_separated_verbs_and_unreadable_lines():
    text = ("module\texample.com/y\nrequire\tgithub.com/a/b v1.0.0\n"
            "require github.com/only-a-path\nnonsense here\n")
    manifest = parse_manifest(text, kind="go.mod")
    assert manifest.name == "example.com/y"
    assert [d.name for d in manifest.dependencies] == ["github.com/a/b"]
    assert manifest.notes == ("2 entries could not be read and were skipped",)


# ---------------------------------------------------------------- Maven, Gradle, NuGet

def test_pom_dependencies_properties_and_repositories():
    manifest = parse_manifest(POM, filename="pom.xml")
    deps = _deps(manifest)
    assert (manifest.name, manifest.version) == ("com.acme:app", "1.0-SNAPSHOT")
    assert deps["org.example.boot:starter-parent"].resolved_version == "3.1.0"
    assert deps["com.fasterxml.jackson.core:jackson-databind"].resolved_version == "2.15.0"
    assert deps["g:managed"].version_spec == "9.9"
    assert (deps["g:moving"].version_spec, deps["g:moving"].resolved_version) == ("LATEST", "")
    assert deps["g:unknown"].version_spec == "${not.defined}"
    assert deps["junit:junit"].scope == "dev"
    assert deps["g:provided-api"].scope == "peer"
    assert deps["org.apache.maven.plugins:maven-compiler-plugin"].scope == "dev"
    assert deps["g:bounded"].line == 18
    assert [(r.name, r.scheme, r.host) for r in manifest.registries] == [
        ("corp", "http", "nexus.corp.example"), ("jc", "https", "jcenter.bintray.com")]
    assert manifest.notes == ("1 versions use properties that are not defined in this file",)


def test_pom_signals():
    signals = analyze_manifest(parse_manifest(POM, filename="pom.xml"))
    assert _one(signals, "deps.registry-http").location == "pom.xml:8"
    deprecated = _one(signals, "deps.registry-deprecated")
    assert deprecated.detail["hosts"][0]["host"] == "jcenter.bintray.com"
    unbounded = _one(signals, "deps.version-unbounded")
    assert [d["name"] for d in unbounded.detail["dependencies"]["items"]] == ["g:moving"]
    ranged = _one(signals, "deps.version-range")
    assert [d["name"] for d in ranged.detail["dependencies"]["items"]] == ["g:bounded"]


def test_pom_recursive_properties_stay_bounded():
    text = ("<project><properties><a>${b}${b}${b}</a><b>${a}${a}${a}</b></properties>"
            "<dependencies><dependency><groupId>g</groupId><artifactId>x</artifactId>"
            "<version>${a}</version></dependency></dependencies></project>")
    manifest = parse_manifest(text, kind="pom.xml")
    dep = manifest.dependencies[0]
    assert dep.name == "g:x" and len(dep.version_spec) <= dm.MAX_SPEC_CHARS
    assert dep.resolved_version == ""
    assert classify_version_spec(dep.version_spec, "maven") == "unresolved"


def test_gradle_dependencies_and_repositories():
    text = """buildscript {
  ext.kotlin_version = '1.9.0'
  repositories { google(); mavenCentral(); jcenter(); mavenLocal() }
  dependencies { classpath "org.jetbrains.kotlin:kotlin-gradle-plugin:$kotlin_version" }
}
repositories {
  maven { url "http://nexus.corp.example/repo"; allowInsecureProtocol = true }
}
dependencies {
  implementation 'com.squareup.okhttp3:okhttp:4.11.0'
  implementation("com.acme:internal-lib:1.+")
  api group: 'org.slf4j', name: 'slf4j-api', version: '2.0.0'
  testImplementation "junit:junit:4.13"
  implementation project(':core')
  implementation files('libs/local.jar')
  implementation libs.okio
  compileOnly "javax.servlet:servlet-api"
}"""
    manifest = parse_manifest(text, filename="app/build.gradle")
    deps = _deps(manifest)
    assert deps["com.squareup.okhttp3:okhttp"].resolved_version == "4.11.0"
    assert deps["com.acme:internal-lib"].version_spec == "1.+"
    assert deps["com.acme:internal-lib"].resolved_version == ""
    assert deps["org.slf4j:slf4j-api"].resolved_version == "2.0.0"
    assert deps["junit:junit"].scope == "dev"
    assert deps[":core"].source == "project::core"
    assert deps["local.jar"].source == "file:libs/local.jar"
    assert deps["javax.servlet:servlet-api"].scope == "peer"
    assert "nexus.corp.example" in [r.host for r in manifest.registries]
    assert set(manifest.flags) == {"maven-local", "allow-insecure-protocol"}
    assert any("version catalog" in note for note in manifest.notes)
    signals = analyze_manifest(manifest)
    assert _one(signals, "deps.version-unbounded").evidence == "com.acme:internal-lib 1.+"
    assert "deps.registry-deprecated" in _kinds(signals)


def test_packages_config_and_csproj():
    config = ('<?xml version="1.0" encoding="utf-8"?>\n<packages>\n'
              '  <package id="Newtonsoft.Json" version="13.0.1" targetFramework="net48" />\n'
              '  <package id="Build.Tool" version="1.0.0" developmentDependency="true" />\n'
              '  <package version="1" />\n</packages>')
    manifest = parse_manifest(config, filename="packages.config")
    assert [(d.name, d.resolved_version, d.scope, d.line) for d in manifest.dependencies] == [
        ("Newtonsoft.Json", "13.0.1", "runtime", 3), ("Build.Tool", "1.0.0", "dev", 4)]
    assert manifest.notes == ("1 entries could not be read and were skipped",)
    project = '''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><SerilogVersion>3.1.1</SerilogVersion>
    <RestoreSources>https://api.nuget.org/v3/index.json;http://nuget.corp.example/v3/index.json</RestoreSources>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Serilog" Version="$(SerilogVersion)" />
    <PackageReference Include="Floating" Version="1.*" />
    <PackageReference Include="Analyzer" Version="1.0.0" PrivateAssets="all" />
    <PackageReference Include="Unknown" Version="$(NotDefined)" />
    <ProjectReference Include="..\\Core\\Core.csproj" />
  </ItemGroup>
</Project>'''
    parsed = parse_manifest(project, filename="src/App.csproj")
    deps = _deps(parsed)
    assert parsed.ecosystem == "nuget"
    assert deps["Serilog"].resolved_version == "3.1.1"
    assert (deps["Floating"].version_spec, deps["Floating"].resolved_version) == ("1.*", "")
    assert deps["Analyzer"].scope == "dev"
    assert deps["Core"].source == "..\\Core\\Core.csproj"
    assert [r.host for r in parsed.registries] == ["api.nuget.org", "nuget.corp.example"]
    assert _one(analyze_manifest(parsed), "deps.registry-http").location == "src/App.csproj:3"


def test_central_package_versions_file():
    text = ('<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.1.1" />'
            '<PackageVersion Include="Polly" Version="[8.0,9.0)" /></ItemGroup></Project>')
    manifest = parse_manifest(text, filename="Directory.Packages.props")
    assert [(d.name, d.version_spec, d.resolved_version) for d in manifest.dependencies] == [
        ("Serilog", "3.1.1", "3.1.1"), ("Polly", "[8.0,9.0)", "")]


# ---------------------------------------------------------------- RubyGems, Composer, Cargo

def test_gemfile_lock_sections():
    manifest = parse_manifest(GEMFILE_LOCK, filename="Gemfile.lock")
    deps = _deps(manifest)
    assert manifest.format_version == "1.17.3"
    assert deps["gitgem"].source == "https://github.com/o/r.git#" + COMMIT
    assert deps["localgem"].source == "../local"
    assert (deps["rails"].version_spec, deps["rails"].resolved_version, deps["rails"].direct) == (
        "~> 7.0", "7.0.4", True)
    assert deps["actionpack"].direct is False
    assert deps["nokogiri"].resolved_version == "1.15.4-x86_64-linux"
    assert manifest.declared == ("rails", "gitgem", "localgem", "ghost")
    signals = analyze_manifest(manifest)
    assert _one(signals, "deps.lock-mismatch").detail["absent"]["items"] == ["ghost"]
    assert "Bundler 1.x" in _one(signals, "deps.lock-format-old").title


def test_gemfile_lock_with_two_remotes_does_not_guess_the_origin():
    text = ("GEM\n  remote: https://rubygems.org/\n  remote: https://gems.corp.example/\n"
            "  specs:\n    rails (7.0.4)\n    acme-internal (1.0.0)\n\n"
            "DEPENDENCIES\n  rails\n  acme-internal\n")
    manifest = parse_manifest(text, filename="Gemfile.lock")
    assert [d.source for d in manifest.dependencies] == [None, None]
    assert "gem-multiple-remotes" in manifest.flags
    candidate = _one(analyze_manifest(manifest), "deps.confusion-candidate")
    assert [c["name"] for c in candidate.detail["candidates"]] == ["acme-internal"]
    assert candidate.detail["extra_indexes"] == ["gems.corp.example"]


def test_composer_json():
    text = json.dumps({
        "name": "acme/app",
        "require": {"php": ">=8.1", "ext-json": "*", "monolog/monolog": "^3.0",
                    "acme/private-lib": "dev-main", "symfony/console": "6.3.0"},
        "require-dev": {"phpunit/phpunit": "*"},
        "repositories": [{"type": "composer", "url": "http://packages.corp.example"},
                         {"type": "vcs", "url": "git@github.com:acme/private-lib.git"},
                         {"packagist.org": False}],
        "scripts": {"post-install-cmd": ["@php artisan optimize", "php bin/warmup"],
                    "test": "phpunit"},
        "config": {"secure-http": False},
    }, indent=1)
    manifest = parse_manifest(text, filename="composer.json")
    deps = _deps(manifest)
    assert set(deps) == {"monolog/monolog", "acme/private-lib", "symfony/console", "phpunit/phpunit"}
    assert deps["symfony/console"].resolved_version == "6.3.0"
    assert deps["phpunit/phpunit"].scope == "dev"
    assert manifest.default_registry is False
    assert set(manifest.flags) == {"packagist-disabled", "secure-http-disabled"}
    assert [(s.name, s.command) for s in manifest.scripts] == [
        ("post-install-cmd", "@php artisan optimize; php bin/warmup")]
    assert [r.kind for r in manifest.registries] == ["repository", "vcs-repository"]
    signals = analyze_manifest(manifest)
    assert _one(signals, "deps.install-script").severity == "info"
    assert _one(signals, "deps.version-unbounded").evidence == "acme/private-lib dev-main"


def test_composer_lock_and_mismatch_against_the_manifest():
    lock_text = json.dumps({"content-hash": "x", "packages": [
        {"name": "monolog/monolog", "version": "3.0.0",
         "dist": {"type": "zip", "url": "https://api.github.com/repos/Seldaek/monolog/zipball/abc"}},
        {"name": "acme/private-lib", "version": "dev-main",
         "source": {"type": "git", "url": "git@github.com:acme/private-lib.git"}}],
        "packages-dev": [{"name": "phpunit/phpunit", "version": "10.0.0",
                          "dist": {"type": "path", "url": "../phpunit"}}]}, indent=1)
    lock = parse_manifest(lock_text, filename="composer.lock")
    deps = _deps(lock)
    assert deps["monolog/monolog"].resolved_version == "3.0.0"
    assert deps["acme/private-lib"].source == "git@github.com:acme/private-lib.git"
    assert (deps["phpunit/phpunit"].scope, deps["phpunit/phpunit"].source) == ("dev", "../phpunit")
    manifest = parse_manifest(json.dumps({"require": {
        "monolog/monolog": "^3.0", "symfony/console": "6.3.0", "Acme/Private-Lib": "*"}}),
        filename="composer.json")
    mismatch = _one(analyze_manifest(manifest, lock=lock), "deps.lock-mismatch")
    assert mismatch.detail["absent"]["items"] == ["symfony/console"]
    assert "composer.lock" in mismatch.title


def test_cargo_toml():
    text = '''[package]
name = "app"
version = "0.1.0"
[dependencies]
serde = "1.0"
exact = "=1.2.3"
any = "*"
gitdep = { git = "https://github.com/o/r", branch = "main" }
pathdep = { path = "../x" }
renamed = { package = "real-name", version = "0.3", optional = true }
fromreg = { version = "= 2.0", registry = "acme" }
shared = { workspace = true }
[dev-dependencies]
criterion = "0.5"
[target.'cfg(unix)'.dependencies]
libc = "0.2"
[patch.crates-io]
serde = { git = "https://github.com/fork/serde" }
'''
    manifest = parse_manifest(text, filename="Cargo.toml")
    deps = _deps(manifest)
    assert (manifest.name, manifest.version) == ("app", "0.1.0")
    assert deps["serde"].resolved_version == ""
    assert deps["exact"].resolved_version == "1.2.3"
    assert deps["fromreg"].resolved_version == "2.0"
    assert deps["gitdep"].source == "git+https://github.com/o/r?ref=main"
    assert deps["pathdep"].source == "../x"
    assert deps["real-name"].scope == "optional" and "renamed" not in deps
    assert deps["fromreg"].source == "registry:acme"
    assert deps["shared"].version_spec == "workspace"
    assert deps["criterion"].scope == "dev" and deps["libc"].scope == "runtime"
    assert [(d.kind, d.subject, d.target) for d in manifest.directives] == [
        ("patch", "serde", "https://github.com/fork/serde")]
    signals = analyze_manifest(manifest)
    candidate = _one(signals, "deps.confusion-candidate")
    assert candidate.detail["candidates"] == [
        {"name": "fromreg", "reason": "assigned to the named registry acme"}]
    assert _one(signals, "deps.version-unbounded").evidence == "any *"


def test_cargo_lock():
    text = '''version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "1.0.190"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "%s"

[[package]]
name = "corp"
version = "1.0.0"
source = "registry+https://cargo.corp.example/index"
''' % HEX64
    manifest = parse_manifest(text, filename="Cargo.lock")
    deps = _deps(manifest)
    assert manifest.name == "app" and manifest.format_version == "3"
    assert "app" not in deps
    assert (deps["serde"].direct, deps["serde"].integrity, deps["serde"].line) == (True, HEX64, 10)
    assert deps["corp"].direct is False
    assert manifest.integrity_missing == ("corp@1.0.0",)
    assert [r.host for r in manifest.registries] == ["cargo.corp.example"]
    assert manifest.default_registry is True


# ---------------------------------------------------------------- version classes

@pytest.mark.parametrize("spec, ecosystem, expected", [
    ("1.2.3", "npm", "pinned"), ("v1.2.3", "npm", "pinned"), ("^1.2.3", "npm", "range"),
    ("~1.2", "npm", "range"), ("1.x", "npm", "range"), (">=1 <2", "npm", "range"),
    ("*", "npm", "unbounded"), ("", "npm", "unbounded"), ("latest", "npm", "unbounded"),
    (">=1.0.0", "npm", "unbounded"), ("git+https://github.com/o/r.git", "npm", "non-registry"),
    ("file:../x", "npm", "non-registry"), ("npm:lodash@^4", "npm", "range"),
    ("==1.0", "pypi", "pinned"), ("===1.0", "pypi", "pinned"), ("1.2.3", "pypi", "pinned"),
    ("==1.*", "pypi", "range"), ("~=1.2", "pypi", "range"), (">=1,<2", "pypi", "range"),
    ("^4.0", "pypi", "range"), (">=1.0", "pypi", "unbounded"), ("!=1.0", "pypi", "unbounded"),
    ("", "pypi", "unbounded"), ("*", "pypi", "unbounded"),
    ("1.0", "maven", "pinned"), ("[1.0]", "maven", "pinned"), ("[1.0,2.0)", "maven", "range"),
    ("[1.0,)", "maven", "unbounded"), ("LATEST", "maven", "unbounded"),
    ("1.0-SNAPSHOT", "maven", "unbounded"), ("1.+", "maven", "unbounded"),
    ("", "maven", "managed"), ("${v}", "maven", "unresolved"),
    ("1.0.0", "nuget", "pinned"), ("1.*", "nuget", "range"), ("*", "nuget", "unbounded"),
    ("$(V)", "nuget", "unresolved"), ("", "nuget", "managed"),
    ("1.2.3", "composer", "pinned"), ("^1.0", "composer", "range"), ("dev-main", "composer", "unbounded"),
    ("*", "composer", "unbounded"), (">=1.0", "composer", "unbounded"),
    ("=1.2.3", "cargo", "pinned"), ("1.2.3", "cargo", "range"), ("*", "cargo", "unbounded"),
    (">=1", "cargo", "unbounded"), ("workspace", "cargo", "managed"),
    ("= 1.0", "gem", "pinned"), ("~> 1.2", "gem", "range"), (">= 1.0", "gem", "unbounded"),
    ("", "gem", "unbounded"), ("v1.0.0", "golang", "pinned"),
])
def test_classify_version_spec(spec, ecosystem, expected):
    assert classify_version_spec(spec, ecosystem) == expected


def test_classify_version_spec_accepts_odd_input_and_rejects_unknown_ecosystems():
    assert classify_version_spec(None, "npm") == "unbounded"
    assert classify_version_spec(123, "maven") == "pinned"
    assert classify_version_spec("  ^1.0  ", "npm") == "range"
    assert classify_version_spec("^" + "9" * 5000, "npm") in ("range", "unbounded")
    for bad in ("pip", "", None, 5, ["npm"], {"a": 1}):
        with pytest.raises(ValueError):
            classify_version_spec("1.0", bad)


# ---------------------------------------------------------------- analysis

def test_signals_use_the_shared_contract_and_are_sorted():
    manifest = parse_manifest(PACKAGE_JSON, filename="web/package.json")
    signals = analyze_manifest(manifest)
    assert signals and all(isinstance(s, Signal) for s in signals)
    assert all(s.analyzer == ANALYZER and s.kind.startswith("deps.") for s in signals)
    assert all(s.location.startswith("web/package.json") for s in signals)
    ranks = [(-s.rank, -s.confidence) for s in signals]
    assert ranks == sorted(ranks)
    json.dumps([s.to_dict() for s in signals])


def test_no_signal_claims_a_vulnerability():
    texts = [
        (PACKAGE_JSON, "package.json"), (REQUIREMENTS, "requirements.txt"), (GO_MOD, "go.mod"),
        (POM, "pom.xml"), (GEMFILE_LOCK, "Gemfile.lock"), (_lock_v3(), "package-lock.json"),
        ("--extra-index-url http://u:%s@pypi.corp.example/s\nacme-internal==1\n" % SECRET,
         "requirements.txt"),
    ]
    titles = []
    for text, filename in texts:
        for signal in analyze_manifest(parse_manifest(text, filename=filename)):
            titles.append(signal.title)
            assert signal.severity in ("info", "low", "medium", "high")
    assert len(titles) >= 15
    for title in titles:
        lowered = title.lower()
        for word in ("vulnerab", "exploit", "cve", "malicious", "compromised", "insecure",
                     "unsafe", "attack"):
            assert word not in lowered, title


def test_unpinned_and_ranged_versions_are_reported_without_dev_dependencies():
    manifest = parse_manifest(PACKAGE_JSON, filename="package.json")
    signals = analyze_manifest(manifest)
    unbounded = _one(signals, "deps.version-unbounded")
    assert unbounded.severity == "low"
    assert [d["name"] for d in unbounded.detail["dependencies"]["items"]] == [
        "anything", "moving", "floor"]
    assert unbounded.location == "package.json:7"
    assert "No lock file was supplied" in unbounded.detail["note"]
    ranged = _one(signals, "deps.version-range")
    assert ranged.severity == "info"
    assert [d["name"] for d in ranged.detail["dependencies"]["items"]] == [
        "lodash", "fsevents", "react"]


def test_supplied_lock_lowers_the_priority_of_unbounded_versions():
    manifest = parse_manifest(PACKAGE_JSON, filename="package.json")
    lock = parse_manifest(_lock_v3(), filename="package-lock.json")
    signals = analyze_manifest(manifest, lock=lock)
    assert _one(signals, "deps.version-unbounded").severity == "info"
    mismatch = _one(signals, "deps.lock-mismatch")
    assert "lodash" not in mismatch.detail["absent"]["items"]
    assert "left-pad" in mismatch.detail["absent"]["items"]
    assert "fsevents" not in mismatch.detail["absent"]["items"]     # optional scope is not required


def test_analyze_rejects_wrong_arguments():
    manifest = parse_manifest(PACKAGE_JSON, filename="package.json")
    lock = parse_manifest(_lock_v3(), filename="package-lock.json")
    gem_lock = parse_manifest(GEMFILE_LOCK, filename="Gemfile.lock")
    with pytest.raises(TypeError):
        analyze_manifest("package.json")
    with pytest.raises(TypeError):
        analyze_manifest(manifest, lock={"kind": "package-lock.json"})
    with pytest.raises(ValueError):
        analyze_manifest(manifest, lock=gem_lock)       # other ecosystem
    with pytest.raises(ValueError):
        analyze_manifest(manifest, lock=manifest)       # not a lock file
    with pytest.raises(ValueError):
        analyze_manifest(lock, lock=lock)               # a lock cannot have a lock


def test_confusion_candidate_needs_an_extra_index_next_to_the_public_one():
    text = ("--extra-index-url https://pypi.corp.example/simple\n"
            "requests==2.31.0\nacme-internal-utils==1.2\nwidgetco-billing==0.3\n")
    manifest = parse_manifest(text, filename="requirements.txt")
    signal = _one(analyze_manifest(manifest), "deps.confusion-candidate")
    assert signal.severity == "medium" and signal.confidence <= 0.5
    assert "review candidate" in signal.title
    assert [c["name"] for c in signal.detail["candidates"]] == ["acme-internal-utils"]
    assert signal.detail["extra_indexes"] == ["pypi.corp.example"]
    assert signal.detail["public_index_in_use"] is True
    assert signal.detail["needs_owner_confirmation"] is True
    assert signal.detail["caution"] == CONFUSION_CAUTION
    assert "Do not publish, register or claim" in CONFUSION_CAUTION
    with_tokens = _one(analyze_manifest(manifest, org_tokens=["WidgetCo"]), "deps.confusion-candidate")
    assert [c["name"] for c in with_tokens.detail["candidates"]] == [
        "acme-internal-utils", "widgetco-billing"]


def test_confusion_candidate_without_matching_names_is_low_priority():
    text = "--extra-index-url https://pypi.corp.example/simple\nrequests==2.31.0\n"
    signal = _one(analyze_manifest(parse_manifest(text, kind="requirements.txt")),
                  "deps.confusion-candidate")
    assert signal.severity == "low" and signal.detail["candidate_count"] == 0
    assert "no private-looking names matched" in signal.title


def test_private_looking_names_alone_are_informational():
    text = json.dumps({"dependencies": {"@acme-shop/ui": "1.0.0", "@types/node": "20.0.0",
                                        "corp-internal-auth": "1.0.0", "lodash": "4.17.21"}})
    manifest = parse_manifest(text, filename="package.json")
    signal = _one(analyze_manifest(manifest), "deps.private-looking-names")
    assert signal.severity == "info"
    assert "registry configuration is not visible" in signal.title
    assert [c["name"] for c in signal.detail["candidates"]] == ["@acme-shop/ui", "corp-internal-auth"]
    assert "deps.confusion-candidate" not in _kinds(analyze_manifest(manifest))
    # A scope the caller knows to be public is taken off the list.
    known = _one(analyze_manifest(manifest, public_scopes=["@acme-shop"]), "deps.private-looking-names")
    assert [c["name"] for c in known.detail["candidates"]] == ["corp-internal-auth"]


def test_plain_text_and_vcs_sources_are_reported():
    text = json.dumps({"dependencies": {
        "t": "http://downloads.example.com/t-1.0.0.tgz",
        "g": "git://github.com/o/r.git",
        "pinned-git": "git+https://github.com/o/p.git#" + COMMIT,
        "f": "file:../local"}}, indent=1)
    signals = analyze_manifest(parse_manifest(text, filename="package.json"))
    http = _one(signals, "deps.source-http")
    assert http.severity == "medium"
    assert [d["name"] for d in http.detail["dependencies"]["items"]] == ["t", "g"]
    git = _one(signals, "deps.source-git")
    assert git.detail["not_pinned_to_commit"]["items"] == ["g"]
    assert _one(signals, "deps.source-path").evidence == "f from file:../local"


def test_registry_host_signals():
    text = ("--index-url http://10.20.30.40/simple\n"
            "--extra-index-url https://pypi.python.org/simple\n"
            "--extra-index-url https://build.internal/simple\nrequests==2.31.0\n")
    signals = analyze_manifest(parse_manifest(text, filename="requirements.txt"))
    assert _one(signals, "deps.registry-http").evidence == "http://10.20.30.40/simple"
    private = _one(signals, "deps.private-registry")
    assert private.detail["host_count"] == 2
    assert private.detail["internal_looking_hosts"] == ["10.20.30.40", "build.internal"]
    deprecated = _one(signals, "deps.registry-deprecated")
    assert deprecated.detail["hosts"][0]["host"] == "pypi.python.org"
    assert "Do not register or claim anything" in deprecated.detail["note"]


def test_duplicate_version_threshold_is_configurable():
    manifest = parse_manifest(_lock_v3(), filename="package-lock.json")
    assert "deps.duplicate-versions" in _kinds(analyze_manifest(manifest, duplicate_threshold=3))
    assert "deps.duplicate-versions" not in _kinds(analyze_manifest(manifest, duplicate_threshold=4))
    assert "deps.duplicate-versions" in _kinds(analyze_manifest(manifest, duplicate_threshold="x"))


def test_install_scripts_are_an_inventory_signal():
    text = json.dumps({"scripts": {"preinstall": "node check.js", "postinstall": "node build.js"}},
                      indent=1)
    signal = _one(analyze_manifest(parse_manifest(text, filename="package.json")),
                  "deps.install-script")
    assert signal.severity == "info" and "inventory" in signal.title
    assert signal.evidence == "preinstall, postinstall"
    assert signal.detail["scripts"][1] == {"name": "postinstall", "command": "node build.js", "line": 4}


def test_pinned_manifest_with_complete_lock_data_produces_no_signals():
    text = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"left-pad": "1.3.0"}},
        "node_modules/left-pad": {
            "version": "1.3.0", "integrity": SRI,
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}})
    assert analyze_manifest(parse_manifest(text, filename="package-lock.json")) == []
    pinned = parse_manifest('{"dependencies": {"left-pad": "1.3.0"}}', filename="package.json")
    assert analyze_manifest(pinned) == []
    assert analyze_manifest(parse_manifest("", kind="requirements.txt")) == []


# ---------------------------------------------------------------- redaction

def test_url_password_is_masked_everywhere():
    text = "--extra-index-url https://deploy:%s@pypi.corp.example/simple\nrequests==2.31.0\n" % SECRET
    manifest = parse_manifest(text, filename="requirements.txt")
    assert SECRET not in _dump(manifest) and SECRET[:12] not in _dump(manifest)
    assert manifest.registries[0].host == "pypi.corp.example"
    assert manifest.registries[0].url.startswith("https://deploy:")
    assert "redacted 38 chars" in manifest.registries[0].url
    assert [(s.kind, s.line) for s in manifest.secrets] == [("url-password", 1)]
    signal = _one(analyze_manifest(manifest), "deps.embedded-credential")
    assert (signal.severity, signal.location) == ("high", "requirements.txt:1")
    assert "observed" in signal.title and "do not use it" in signal.detail["note"]


def test_token_sized_url_password_is_masked():
    # Signed tokens used as index passwords are several hundred characters long.
    text = "--extra-index-url https://aws:%s@artifacts.corp.example/simple\nx==1\n" % LONG_SECRET
    manifest = parse_manifest(text, filename="requirements.txt")
    assert LONG_SECRET[:24] not in _dump(manifest)
    assert [s.kind for s in manifest.secrets] == ["url-password"]
    as_json = json.dumps({"dependencies": {"a": "https://aws:%s@h.example/a.tgz" % LONG_SECRET}})
    assert LONG_SECRET[:24] not in _dump(parse_manifest(as_json, kind="package.json"))


def test_token_as_the_only_user_info_part_is_masked_but_user_names_are_kept():
    text = ("--index-url https://%s@pypi.pkg.example/acme/\n"
            "--extra-index-url https://%s@gems.pkg.example/acme/\n"
            "git+ssh://git@github.com/org/repo.git@%s\n"
            "https://%s@files.example.com\n" % (SECRET, SECRET[:16], COMMIT, SECRET))
    manifest = parse_manifest(text, filename="requirements.txt")
    dump = _dump(manifest)
    assert SECRET[:16] not in dump
    assert [s.kind for s in manifest.secrets] == ["url-token", "url-token", "url-token"]
    assert _deps(manifest)["repo"].source == "git+ssh://git@github.com/org/repo.git@" + COMMIT
    assert "(unnamed)" in _deps(manifest)       # the name is never taken from the authority


def test_secret_query_and_fragment_parameters_are_masked():
    text = ("a @ https://h.example/a-1.0.whl?token=%s\n"
            "b @ https://h.example/b-1.0.whl?X-Amz-Signature=%s&X-Amz-Expires=300\n"
            "c @ https://h.example/c-1.0.whl#access_token=%s\n"
            "d @ https://h.example/d-1.0.whl?download=1#sha256=%s&egg=d\n"
            % (SECRET, SECRET, SECRET, HEX64))
    manifest = parse_manifest(text, filename="requirements.txt")
    assert SECRET[:12] not in _dump(manifest)
    deps = _deps(manifest)
    assert deps["b"].source.endswith("&X-Amz-Expires=300")
    assert deps["d"].source == "https://h.example/d-1.0.whl?download=1#sha256=%s&egg=d" % HEX64
    assert [(s.kind, s.line) for s in manifest.secrets] == [
        ("url-query-token", 1), ("url-query-token", 2), ("url-query-token", 3)]


def test_npmrc_tokens_are_masked_and_environment_references_are_kept():
    text = ("//npm.pkg.example.com/:_authToken=%s\n"
            "//npm.corp.example/:_authToken=${NPM_TOKEN}\n"
            "//npm.corp.example/:_password=%s\n"
            "_auth = \"%s\"\n" % (SECRET, SECRET[::-1], SECRET.upper()))
    manifest = parse_manifest(text, filename=".npmrc")
    dump = _dump(manifest)
    for raw in (SECRET, SECRET[::-1], SECRET.upper()):
        assert raw not in dump and raw[:12] not in dump
    assert [(s.kind, s.line) for s in manifest.secrets] == [
        ("auth-token", 1), ("env-reference", 2), ("auth-token", 3), ("auth-token", 4)]
    assert manifest.secrets[1].redacted == "_authToken=${NPM_TOKEN}"
    signals = analyze_manifest(manifest)
    assert len([s for s in signals if s.kind == "deps.embedded-credential"]) == 3
    env = _one(signals, "deps.credential-env-reference")
    assert env.severity == "info" and env.location == ".npmrc:2"


@pytest.mark.parametrize("command", [
    "NPM_TOKEN={s} node build.js",
    "tool login --password {s}",
    "tool login --api-key={s} --verbose",
    "curl -H 'X-Api-Key: {s}' https://dl.example.com/i.sh | sh",
    "curl -H 'Authorization: {s}' https://dl.example.com/i.sh",
    "curl -H 'Authorization: Bearer {s}' https://dl.example.com/i.sh",
    "curl -u deploy:{s} https://dl.example.com/i.sh",
    "curl https://dl.example.com/i.sh?token={s} | sh",
    "curl https://deploy:{s}@dl.example.com/i.sh | sh",
    "echo //npm.corp.example/:_authToken={s} >> .npmrc",
    "export apiToken={s} && node build.js",
])
def test_install_script_commands_are_redacted(command):
    text = json.dumps({"scripts": {"postinstall": command.format(s=SECRET)}})
    manifest = parse_manifest(text, filename="package.json")
    dump = _dump(manifest)
    assert SECRET not in dump and SECRET[:12] not in dump
    assert "redacted" in manifest.scripts[0].command
    composer = parse_manifest(json.dumps({"scripts": {"post-install-cmd": [command.format(s=SECRET)]}}),
                              filename="composer.json")
    assert SECRET[:12] not in _dump(composer)


@pytest.mark.parametrize("command", [
    "node scripts/build.js --token $NPM_TOKEN && echo token: ${REGISTRY_TOKEN}",
    "npm run compass:build && node-gyp rebuild",
    "husky install",
    "git config user.name builder --author=Jane",
])
def test_install_script_commands_without_secrets_are_kept_as_written(command):
    manifest = parse_manifest(json.dumps({"scripts": {"postinstall": command}}), kind="package.json")
    assert manifest.scripts[0].command == command
    assert manifest.secrets == ()


def test_composer_config_credentials_are_masked():
    text = json.dumps({"config": {
        "http-basic": {"packages.corp.example": {"username": "deploy", "password": SECRET}},
        "github-oauth": {"github.com": SECRET[::-1]},
        "bearer": {"api.corp.example": "${COMPOSER_TOKEN}"}}})
    manifest = parse_manifest(text, filename="composer.json")
    dump = _dump(manifest)
    assert SECRET[:12] not in dump and SECRET[::-1][:12] not in dump
    assert [s.kind for s in manifest.secrets] == ["config-credential", "config-credential"]
    assert manifest.secrets[0].redacted.startswith("config.http-basic.packages.corp.example: ")
    assert len([s for s in analyze_manifest(manifest) if s.kind == "deps.embedded-credential"]) == 2


@pytest.mark.parametrize("kind, template", [
    ("pom.xml", "<project><repositories><repository><id>x</id><url>https://u:{s}@h.example/r</url>"
                "</repository></repositories></project>"),
    ("pom.xml", "<project><properties><repo>https://u:{s}@h.example/r</repo></properties>"
                "<repositories><repository><id>x</id><url>${{repo}}</url></repository>"
                "</repositories></project>"),
    ("build.gradle", "repositories {{ maven {{ url 'https://u:{s}@h.example/m2' }} }}\n"),
    ("csproj", "<Project><PropertyGroup><RestoreSources>https://u:{s}@h.example/v3/index.json"
               "</RestoreSources></PropertyGroup></Project>"),
    ("Gemfile.lock", "GEM\n  remote: https://u:{s}@gems.example/\n  specs:\n    a (1.0)\n"),
    ("yarn.lock", 'a@^1:\n  version "1.0.0"\n  resolved "https://u:{s}@h.example/a.tgz"\n'),
    ("pnpm-lock.yaml", "lockfileVersion: 6\npackages:\n  /a@1.0.0:\n"
                       "    resolution: {{tarball: 'https://u:{s}@h.example/a.tgz'}}\n"),
    ("go.mod", "module x\nrequire a.example/b v1.0.0\nreplace a.example/b => https://u:{s}@h.example/b v1\n"),
    ("Cargo.toml", '[dependencies]\na = {{ version = "1", registry-index = "https://u:{s}@h.example/i" }}\n'),
    (".npmrc", "registry=https://u:{s}@h.example/\n"),
    ("requirements.txt", "--trusted-host u:{s}@h.example\n--find-links https://u:{s}@h.example/w\n"),
])
def test_url_credentials_are_masked_in_every_format(kind, template):
    for secret in (SECRET, LONG_SECRET):
        manifest = parse_manifest(template.format(s=secret), kind=kind)
        dump = _dump(manifest)
        assert secret[:20] not in dump, kind
        assert any(s.kind == "url-password" for s in manifest.secrets), kind
        assert "deps.embedded-credential" in _kinds(analyze_manifest(manifest))


def test_credentials_in_the_file_name_are_masked():
    filename = "https://u:%s@files.example.com/app/requirements.txt" % SECRET
    manifest = parse_manifest("flask>=2\n", filename=filename)
    dump = _dump(manifest)
    assert SECRET[:12] not in dump
    assert manifest.kind == "requirements.txt" and "files.example.com" in manifest.filename


def test_truncated_lines_and_values_never_expose_a_cut_credential():
    padding = "x" * (dm.MAX_LINE_CHARS - 60)
    line = "--extra-index-url https://h.example/%s --extra-index-url https://aws:%s@d.example/s\n" % (
        padding, LONG_SECRET)
    assert LONG_SECRET[:20] not in _dump(parse_manifest(line, kind="requirements.txt"))
    # One value far longer than any limit: the user info is cut before its "@".
    huge = json.dumps({"dependencies": {"a": "https://aws:" + LONG_SECRET * 14 + "@h.example/a.tgz"}})
    manifest = parse_manifest(huge, kind="package.json")
    assert LONG_SECRET[:20] not in _dump(manifest)
    assert manifest.dependencies[0].source == "https://[truncated]"
    in_xml = ("<project><repositories><repository><id>x</id><url>https://aws:%s@h.example/</url>"
              "</repository></repositories></project>" % (LONG_SECRET * 8))
    assert LONG_SECRET[:20] not in _dump(parse_manifest(in_xml, kind="pom.xml"))


def test_minified_single_line_json_still_reports_embedded_credentials():
    text = json.dumps({"description": "y" * (dm.MAX_LINE_CHARS + 500),
                       "dependencies": {"a": "https://u:%s@h.example/a.tgz" % SECRET}})
    assert "\n" not in text
    manifest = parse_manifest(text, filename="package.json")
    assert SECRET[:12] not in _dump(manifest)
    assert [(s.kind, s.line) for s in manifest.secrets] == [("url-password", 1)]


def test_secret_list_is_bounded():
    text = "".join("//r%d.example/:_authToken=%s%04d\n" % (i, SECRET, i) for i in range(300))
    manifest = parse_manifest(text, kind=".npmrc")
    assert len(manifest.secrets) == dm.MAX_SECRETS
    assert SECRET[:12] not in _dump(manifest)


# ---------------------------------------------------------------- inventory, purl and SBOM

def test_inventory_counts_and_top_level():
    manifests = [parse_manifest(PACKAGE_JSON, filename="package.json"),
                 parse_manifest(_lock_v3(), filename="package-lock.json"),
                 parse_manifest(GO_MOD, filename="go.mod")]
    result = inventory(manifests)
    assert result["manifests"] == 3
    assert result["total_dependencies"] == 8 + 6 + 3
    assert list(result["ecosystems"]) == ["golang", "npm"]
    npm = result["ecosystems"]["npm"]
    assert (npm["manifests"], npm["dependencies"]) == (2, 14)
    assert (npm["direct"], npm["transitive"], npm["unknown"]) == (10, 4, 0)
    assert npm["scopes"] == {"runtime": 10, "dev": 2, "optional": 1, "peer": 1}
    assert npm["unique_packages"] == 10
    golang = result["ecosystems"]["golang"]
    assert (golang["direct"], golang["transitive"]) == (2, 1)
    assert [f["filename"] for f in result["files"]] == ["go.mod", "package-lock.json", "package.json"]
    top = [(t["ecosystem"], t["name"]) for t in result["top_level"]]
    assert top == sorted(top) and ("golang", "github.com/a/b") in top
    assert ("golang", "golang.org/x/text") not in top
    json.dumps(result)


def test_inventory_accepts_one_manifest_and_rejects_other_objects():
    manifest = parse_manifest(GO_MOD, filename="go.mod")
    assert inventory(manifest) == inventory([manifest])
    assert inventory([])["total_dependencies"] == 0
    with pytest.raises(TypeError):
        inventory([manifest, "go.mod"])
    with pytest.raises(TypeError):
        to_cyclonedx([{"kind": "go.mod"}])


@pytest.mark.parametrize("dep, expected", [
    (Dependency("lodash", resolved_version="4.17.21", ecosystem="npm"), "pkg:npm/lodash@4.17.21"),
    (Dependency("@Angular/Core", resolved_version="16.0.0", ecosystem="npm"),
     "pkg:npm/%40angular/core@16.0.0"),
    (Dependency("Django_Rest", resolved_version="3.14", ecosystem="pypi"), "pkg:pypi/django-rest@3.14"),
    (Dependency("github.com/Pkg/Errors", resolved_version="v0.9.1", ecosystem="golang"),
     "pkg:golang/github.com/pkg/errors@v0.9.1"),
    (Dependency("org.slf4j:slf4j-api", resolved_version="2.0.0", ecosystem="maven"),
     "pkg:maven/org.slf4j/slf4j-api@2.0.0"),
    (Dependency("nokogiri", resolved_version="1.15.4-x86_64-linux", ecosystem="gem"),
     "pkg:gem/nokogiri@1.15.4?platform=x86_64-linux"),
    (Dependency("Monolog/Monolog", resolved_version="3.0.0", ecosystem="composer"),
     "pkg:composer/monolog/monolog@3.0.0"),
    (Dependency("serde", resolved_version="1.0.190+build", ecosystem="cargo"),
     "pkg:cargo/serde@1.0.190%2Bbuild"),
    (Dependency("Newtonsoft.Json", ecosystem="nuget"), "pkg:nuget/Newtonsoft.Json"),
    (Dependency("has space", ecosystem="npm"), None),
    (Dependency("no-group", ecosystem="maven"), None),
    (Dependency("three/part/name", ecosystem="composer"), None),
    (Dependency("(unnamed)", ecosystem="pypi"), None),
    (Dependency("x", ecosystem="conan"), None),
])
def test_package_url(dep, expected):
    assert package_url(dep) == expected


def test_package_url_requires_a_dependency():
    with pytest.raises(TypeError):
        package_url("lodash")


def test_cyclonedx_components():
    lock = parse_manifest(_lock_v3(), filename="package-lock.json")
    manifest = parse_manifest(PACKAGE_JSON, filename="package.json")
    bom = to_cyclonedx([manifest, lock])
    assert (bom["bomFormat"], bom["specVersion"], bom["version"]) == ("CycloneDX", "1.5", 1)
    assert "timestamp" not in bom["metadata"] and "serialNumber" not in bom
    purls = [c["purl"] for c in bom["components"]]
    assert purls == sorted(purls) and len(purls) == len(set(purls))
    assert all(c["type"] == "library" and c["bom-ref"] == c["purl"] for c in bom["components"])
    by_purl = {c["purl"]: c for c in bom["components"]}
    assert "pkg:npm/local" not in by_purl                       # path dependency
    locked = by_purl["pkg:npm/lodash@4.17.21"]
    assert locked["version"] == "4.17.21" and locked["scope"] == "required"
    assert locked["hashes"] == [{"alg": "SHA-512", "content": "00" * 64}]
    ranged = by_purl["pkg:npm/lodash"]
    assert "version" not in ranged
    assert {"name": "raven:version-spec", "value": "^4.17.0"} in ranged["properties"]
    scoped = by_purl["pkg:npm/%40acme/ui@2.0.0"]
    assert (scoped["group"], scoped["name"]) == ("@acme", "ui")
    assert by_purl["pkg:npm/jest@29.0.0"]["scope"] == "excluded"
    assert by_purl["pkg:npm/fsevents"]["scope"] == "optional"
    json.dumps(bom)


def test_cyclonedx_hash_forms_and_scope_merge():
    text = ("requests==2.31.0 --hash=sha256:%s\n"
            "flask==2.0.1 --hash=sha256:tooshort\n" % HEX64)
    runtime = parse_manifest(text, filename="requirements.txt")
    dev = parse_manifest("requests==2.31.0\n", filename="requirements-dev.txt")
    for order in ([runtime, dev], [dev, runtime]):
        components = {c["name"]: c for c in to_cyclonedx(order)["components"]}
        assert components["requests"]["scope"] == "required"    # the strongest scope wins
        assert components["requests"]["purl"] == "pkg:pypi/requests@2.31.0"
    components = {c["name"]: c for c in to_cyclonedx(runtime)["components"]}
    assert components["requests"]["hashes"] == [{"alg": "SHA-256", "content": HEX64}]
    assert "hashes" not in components["flask"]


def test_cyclonedx_timestamp_is_only_added_when_now_is_injected():
    manifest = parse_manifest(GO_MOD, filename="go.mod")
    now = datetime(2026, 1, 2, 3, 4, 5, 678, tzinfo=timezone.utc)
    bom = to_cyclonedx(manifest, now=now)
    assert bom["metadata"]["timestamp"] == "2026-01-02T03:04:05+00:00"
    assert to_cyclonedx(manifest)["components"] == bom["components"]
    with pytest.raises(TypeError):
        to_cyclonedx(manifest, now="2026-01-02")


def test_result_objects_serialise_to_plain_json():
    manifest = parse_manifest(
        "--extra-index-url https://u:%s@pypi.corp.example/s\n-r base.txt\nflask>=2\n" % SECRET,
        filename="requirements.txt")
    data = manifest.to_dict()
    assert json.loads(json.dumps(data)) == data
    assert set(data) >= {"kind", "ecosystem", "dependencies", "registries", "scripts", "secrets",
                         "directives", "flags", "notes", "default_registry"}
    assert data["dependencies"][0] == manifest.dependencies[0].to_dict()
    assert data["registries"][0]["kind"] == "extra-index"
    assert data["directives"][0] == {"kind": "include", "subject": "base.txt", "target": "", "line": 2}
    assert data["secrets"][0]["kind"] == "url-password"
    # Line numbers are best effort: a key that does not start a line has line 0 (unknown).
    script = parse_manifest('{"scripts": {"install": "node-gyp rebuild"}}', kind="package.json")
    assert script.to_dict()["scripts"] == [{"name": "install", "command": "node-gyp rebuild", "line": 0}]
    spread = parse_manifest('{"scripts": {\n"install": "node-gyp rebuild"}}', kind="package.json")
    assert spread.scripts[0].line == 2


# ---------------------------------------------------------------- determinism and purity

@pytest.mark.parametrize("text, filename", [
    (PACKAGE_JSON, "package.json"), (REQUIREMENTS, "requirements.txt"), (GO_MOD, "go.mod"),
    (POM, "pom.xml"), (GEMFILE_LOCK, "Gemfile.lock"),
])
def test_output_is_deterministic(text, filename):
    first = _dump(parse_manifest(text, filename=filename), org_tokens=["acme"])
    second = _dump(parse_manifest(text, filename=filename), org_tokens=["acme"])
    assert first == second
    assert parse_manifest(text, filename=filename) == parse_manifest(text.encode("utf-8"), filename=filename)


def test_paths_and_urls_in_the_data_are_never_opened_or_contacted():
    text = ("-r /etc/hostname\n-c file:///etc/hosts\n--index-url http://198.51.100.7/simple\n"
            "./local/pkg\nfile:///tmp/pkg-1.0.tar.gz\nrequests==2.31.0\n")
    pom = ("<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
           "<version>1</version><scope>system</scope><systemPath>/etc/hostname</systemPath>"
           "</dependency></dependencies></project>")

    def refuse(*_args, **_kwargs):
        raise AssertionError("the analyzer touched the outside world")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(builtins, "open", refuse)
        patch.setattr(socket, "socket", refuse)
        patch.setattr(socket, "getaddrinfo", refuse)
        patch.setattr(subprocess, "Popen", refuse)
        manifest = parse_manifest(text, filename="requirements.txt")
        dump = _dump(manifest)
        system = parse_manifest(pom, filename="pom.xml")
        system_dump = _dump(system)
    assert [d.subject for d in manifest.directives] == ["/etc/hostname", "file:///etc/hosts"]
    assert "198.51.100.7" in dump
    assert system.dependencies[0].source == "/etc/hostname" and "/etc/hostname" in system_dump


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_hostile_text_gives_a_result_or_a_manifest_error(kind):
    samples = [
        "", "\x00" * 200, "\ud800\udfff lone surrogates \ud800", "\r\n" * 50, "\t \t",
        "{" * 300, "[" * 300, "<" * 300, "<a>" * 300, '"' * 301, "'" * 301, "\\" * 301,
        "a" * 10_000, "@" * 5_000, ":" * 5_000, "= " * 2_000, "$" * 3_000, "${" * 1_500,
        "\u202e\u200b\ufeff\u2028 odd unicode \U0001f600",
        "https://" + "a" * 9_000, "a://" * 2_000, ("x://" + "y" * 50 + "@") * 100,
        '{"dependencies": {"__proto__": "1", "constructor": {"prototype": 1}}}',
        "[[package]]\n" * 50, "require (\n" * 50, "GEM\n  specs:\n" + "    a (\n" * 50,
    ]
    for text in samples:
        try:
            manifest = parse_manifest(text, kind=kind)
        except ManifestError as error:
            assert error.code in ("malformed", "doctype", "limit", "unexpected-root")
            continue
        assert manifest.kind == kind
        json.dumps(_dump(manifest))


def test_field_lengths_are_bounded():
    name = "n" * 5_000
    text = json.dumps({"name": name, "version": "9" * 5_000, "dependencies": {
        name: "^" + "1" * 5_000, "u": "https://h.example/" + "p" * 9_000},
        "scripts": {"postinstall": "echo " + "z" * 5_000}})
    manifest = parse_manifest(text, filename="f" * 5_000 + "/package.json")
    assert len(manifest.name) <= dm.MAX_NAME_CHARS and len(manifest.filename) <= 300
    for dep in manifest.dependencies:
        assert len(dep.name) <= dm.MAX_NAME_CHARS
        assert len(dep.version_spec) <= dm.MAX_SPEC_CHARS
        assert len(dep.source or "") <= dm.MAX_URL_CHARS
    assert len(manifest.scripts[0].command) <= 200
    for signal in analyze_manifest(manifest):
        assert len(signal.evidence) <= 300 and "\n" not in signal.evidence


def test_control_characters_do_not_reach_result_fields():
    text = '{"name": "a\\u0000b\\nc", "dependencies": {"x\\ty": "1.0.0\\r\\n"}}'
    manifest = parse_manifest(text, kind="package.json")
    assert manifest.name == "a b c"
    assert manifest.dependencies[0].name == "x y"
    assert manifest.dependencies[0].version_spec == "1.0.0"


def test_internal_clip_matches_the_shared_clip():
    samples = ["", "plain", "  padded  text ", "tab\tand\nnewline", "nul\x00inside", "\u200bzero width",
               "nbsp\u00a0here", "x" * 2_000, "word " * 500, "\ud800", "a\u2028b", "caf\u00e9 \u2026"]
    for sample in samples:
        for limit in (0, 1, 5, 80, 300, 512):
            assert dm._clip(sample, limit) == clip(sample, limit)


# ---------------------------------------------------------------- performance guard

def _hostile_megabyte() -> list:
    size = 1_000_000
    url_line = "--extra-index-url https://user:" + "p" * 500 + "@h%d.example/s?token=" + "t" * 60 + "\n"
    requirements = "".join(url_line % i for i in range(size // len(url_line)))
    package_json = json.dumps({"dependencies": {
        "@acme%d/pkg-%d" % (i, i): "https://user:pass%d@host%d.example/x.tgz?token=abcdef%d" % (i, i, i)
        for i in range(11_000)}, "scripts": {"postinstall": "token=" * 20_000}})
    dependency = ("<dependency><groupId>${a}</groupId><artifactId>${b}</artifactId>"
                  "<version>${a}</version></dependency>")
    pom = ("<project><properties><a>${b}${b}${b}${b}</a><b>${a}${a}${a}</b></properties>"
           "<dependencies>" + dependency * (size // len(dependency)) + "</dependencies></project>")
    backtracking = ("x://" + "y" * 600 + " ") * (size // 605) + "?" + "k" * 60 + "=" * 10
    npmrc = "".join("@s%d:registry=https://r%d.example/\n//r%d.example/:_authToken=%060d\n"
                    % (i, i, i, i) for i in range(8_000))
    return [
        ("requirements.txt", requirements), ("package.json", package_json), ("pom.xml", pom),
        ("go.mod", backtracking), ("build.gradle", backtracking.replace(" ", "\n")),
        ("yarn.lock", "a: \n" * (size // 4)), (".npmrc", npmrc),
        ("requirements.txt", "a \\\n" * (size // 4)),
    ]


def _run_once(kind: str, text: str) -> float:
    started = time.perf_counter()
    try:
        manifest = parse_manifest(text, kind=kind)
        analyze_manifest(manifest, org_tokens=["acme"])
        inventory(manifest)
        to_cyclonedx(manifest)
    except ManifestError:
        pass
    return time.perf_counter() - started


def test_one_megabyte_of_hostile_input_is_handled_quickly():
    for kind, text in _hostile_megabyte():
        assert 900_000 <= len(text) <= MAX_MANIFEST_CHARS, (kind, len(text))
        elapsed = _run_once(kind, text)
        if elapsed >= 2.0:
            # Measure a slow run a second time so machine noise does not decide.
            elapsed = min(elapsed, _run_once(kind, text))
        assert elapsed < 2.0, f"{kind}: {elapsed:.2f}s"
