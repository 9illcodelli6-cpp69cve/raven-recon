import base64
import hashlib
import time

import pytest

from raven.active.nuclei import loader
from raven.active.nuclei.dsl import DslError, Page, Unresolved, compile_expr, go_regex, mmh3, render
from raven.active.nuclei.loader import Skip, YamlError, _Reader, load_template, parse_flow, read_yaml

ENV = {"status_code": 200, "body": 'Hello <b>World</b> v2.4.1 "x": 1', "n": "7", "header": "Server: a\r\n", "ok": True}


def ev_mmh3():
    return str(mmh3(b"Zm9v\n"))


def ev(text, **env):
    return compile_expr(text).eval({**ENV, **env})


@pytest.mark.parametrize("text,want", [
    ('status_code == 200 && contains(body, "World")', True),
    ("status_code==404||contains_all(tolower(body),'hello','world')", True),
    ("contains_all(body, 'Hello', 'nope')", False), ("contains_any(body, 'nope', 'Hello')", True),
    ("!contains(body, 'nope') && !(1 > 2)", True), ("!contains(body, 'World')", False),
    ("status_code in (200, 302)", True), ("status_code in (301, 302)", False),
    ("1 + 2 * 3 == 7", True), ("(1 + 2) * 3 - 1", 8), ("-2 + 5", 3), ("7 % 4", 3), ("9 / 2 >= 4.5", True),
    ("n == 7 && n < 10 && n > 6.5", True), ("'a' + 1 + 'b'", "a1b"), ("'10' > '9'", True),
    (r"regex('v\\d+\\.\\d+', body)", True), (r"regex('v\d+\.\d+$', body)", False), ("body =~ 'W.rld'", True),
    ("compare_versions('2.4.1', '>= 2.4', '< 2.5')", True), ("compare_versions('2.4.1', '>=2.0,<2.4.1')", False),
    ("compare_versions('2.5.0-beta1', '< 2.5')", False),
    ("compare_versions('2.5.0-beta1', '< 2.5.0-beta2')", True), ("compare_versions('2.5.0-rc.2', '>= 2.5-rc.10')", False),
    ("compare_versions('2.4.41-1ubuntu4', '< 2.4.50')", False), ("compare_versions('1.0-a', '!= 1.0')", True),
    ("mmh3(base64_py('foo'))", ev_mmh3()), ("compare_versions('v1.10', '> 1.9')", True),
    ("len('é')", 2), ("md5('a')", hashlib.md5(b"a").hexdigest()), ("sha256('a')", hashlib.sha256(b"a").hexdigest()),
    ("base64_decode(base64('x y'))", "x y"), ("hex_encode('AB')", "4142"), ("hex_decode('4142')", "AB"),
    ("url_encode('a b&/')", "a%20b%26%2F"), ("url_decode('a%20b')", "a b"), ("to_upper(trim_prefix('abc','a'))", "BC"),
    ("concat('a', 1, 'b')", "a1b"), ("join('-', 'a', 'b')", "a-b"), ("replace('aXa','X','-')", "a-a"),
    (r"replace_regex('v12', 'v(\d+)', 'n$1')", "n12"), ("reverse('abc')", "cba"), ("repeat('ab', 3)", "ababab"),
    ("substr('abcdef', 1, 3)", "bc"), ("index(split('a,b,c', ','), 1)", "b"), ("starts_with(body, 'Hell')", True),
    ("to_number('5') + 1", 6), ("dec_to_hex(255)", "ff"), ("html_unescape('&lt;')", "<"), ('"a\\"b"', 'a"b'),
    ("ok == true", True), ("len(rand_base(5)) == 5 && rand_int(3, 3) == 3", True),
])
def test_expressions(text, want):
    assert ev(text) == want


@pytest.mark.parametrize("text", [
    "1 +", "(1", "contains(body 'a')", "a b", "contains(body,)", "$x", "__import__('os')", "body.upper()", "x = 1",
    "wait_for(10)", "'open", "(" * 100 + "1" + ")" * 100, "", "1 2"])
def test_unreadable_expressions_are_refused(text):
    with pytest.raises(DslError):
        compile_expr(text)


@pytest.mark.parametrize("text", [
    "missing == 1", "body && true", "!status_code", "contains(body)", "repeat('a', 99999999)", "1 / 0", "'a' * 2",
    "index(split('a', ','), 9)", "hex_decode('ff')", "compare_versions('', '> 1')", "compare_versions('abc', '< 9')",
    "regex('(a+)+$', body)"])
def test_evaluation_errors_are_errors_not_answers(text):
    with pytest.raises(DslError):
        ev(text)


def test_short_circuit_and_names():
    assert ev("ok || missing") is True
    e = compile_expr("contains(body_2, token) && md5(x) == 'a'")
    assert e.names == {"body_2", "token", "x"} and e.functions == {"contains", "md5"}


def test_render():
    env = {"a": "1", "BaseURL": "http://h", "interactsh-url": "tok.oob.test", "evil": "{{a}}"}
    assert render("{{BaseURL}}/{{a}}?x={{ base64('q') }}", env) == "http://h/1?x=cQ=="
    assert render("{{base64('curl {{interactsh-url}}')}}", env) == render("{{base64(concat('curl ', interactsh-url))}}", env)
    assert render("{{evil}}", env) == "{{a}}", "a value is never expanded again"
    for literal in ("{{7*7}}", "{{config.items()}}", "{{'a'}}", "{{", "{{'", "}}{{}}", "{% x %}", "{{ [].__class__ }}"):
        assert render(literal, env) == literal
    assert render("{{'{{a}}", env) == "{{'1"
    with pytest.raises(Unresolved):
        render("{{token}}", env)
    with pytest.raises(DslError):
        render("{{nosuch('a')}}", env)


@pytest.mark.parametrize("pattern,text,want", [
    (r"(?i)version", "VERSION", "VERSION"), (r"a(?i)b|c", "aB", "aB"), (r"a(?i)b|c", "C", "C"), (r"a(?i)b|c", "AB", None),
    (r"(?i:x)y", "Xy", "Xy"), (r"(?i:x)y", "XY", None), (r"end\z", "the end", "end"), (r"end$", "end\n", None),
    (r"(?m)^b$", "a\nb\nc", "b"), (r"^b", "a\nb", None), (r"a.b", "a\nb", None), (r"(?s)a.b", "a\nb", "a\nb"),
    (r"[[:alpha:]]+\x{31}", "--ab1", "ab1"), (r"\Qa.b\E", "a.b", "a.b"), (r"\Qa.b\E", "axb", None), (r"x{,3}", "x{,3}", "x{,3}"),
    (r'{"a":\s*"(\w+)"', '{"a": "b"', '{"a": "b"'), (r"[[a&&b]+", "[&&", "[&&"), (r"[]a]+", "]a", "]a"),
    (r"(?:\d{1,3}\.){3}\d{1,3}", "ip 10.0.0.12", "10.0.0.12"), (r"(?P<v>\d+)", "v12", "12"), (r"é+", "aéé", "éé"),
    (r"([\w-]+\.)+com", "x a.b-c.com", "a.b-c.com"), (r"(?:\x22|'|\s){0,3}k", "\"' k", "\"' k")])
def test_go_regex(pattern, text, want):
    assert go_regex(pattern).search(text) == (want, True)


@pytest.mark.parametrize("pattern", [
    "(a+)+$", "(a|aa)+$", "(a|a)*b", "(.*)*x", "(.*,){20}x", "((a{0,5}){0,5}){0,5}b", r"(\w+\s?)+$", ".*.*.*.*.*x",
    "(?=a)b", "(?<!a)b", r"(a)\1", "a++", "a**", r"\pL", "(", "a)", "[a", "*a", "", "x" * 9000])
def test_refused_regex(pattern):
    with pytest.raises(DslError):
        go_regex(pattern)


def test_regex_on_large_text():
    far = "x y " * 200_000 + "a@b.example"
    assert go_regex(r"[a-z0-9]+@[a-z.]+\.[a-z]+").search(far) == ("a@b.example", True)
    assert go_regex(r"([0-9]+)-id").findall("7-id 12-id 7-id", 1) == ["7", "12", "7"]
    start = time.monotonic()
    found, complete = go_regex(r"(?s)<t>.*</t>x").search("<t>" * 300_000)
    assert found is None and not complete and time.monotonic() - start < 4


YAML = r'''# comment
id: sample-one   # trailing
info:
  name: "A: \"quoted\" \x41\u00e9 name"
  description: first line
    second line

    new paragraph
  quoted: 'it''s
    folded'
  severity: high
  url: http://x.test/#frag
  empty:
  tilde: ~
  version: 1.10
  reference:
  - https://a.test/?a=b#c
  - 'x # y'
  tags: a,b
  map: {a: 1, "b c": [x, 'y, z'], d: {e: f}, g: }
  list: [1, "two", three four,
    five]   # multi
  none: []
http:
  - raw:
      - |
        POST /x HTTP/1.1
        Host: {{Hostname}}

        {"a": "b"}   # kept

      - |+
        keep

      - |-
        strip
    folded: >
      one
      two

      three
        indented
      four
    hint: |2
          deep
        less
    matchers:
      - type: word
        words: ["a", "b"]
        "quoted key": v
      -
        type: dsl
        dsl:
          - "contains(body, 'x: y')"
          - a == 1 && b
      - - nested
        - list
    X-Key-: a:b
last: |
  tail


'''


def test_yaml_reader_agrees_with_pyyaml():
    yaml = pytest.importorskip("yaml")
    for text in (YAML, YAML.rstrip("\n"), YAML.replace("\n", "\r\n"), "---\n" + YAML, "- a\n- b: c\n  d: e\n", "a: |+\n  x\n\n",
                 "a: >-\n\n  x\n\n   y\n  z\n", '"k": "a\\\n  b"\n', "a:\n- 1\n-\n- 2\nb: 3\n", "plain", "", "a: ''\n"):
        assert _Reader(text).document() == (yaml.load(text, Loader=yaml.BaseLoader) or ""), text
    doc = _Reader(YAML).document()
    assert doc["info"]["version"] == "1.10" and doc["http"][0]["raw"][0].endswith('{"a": "b"}   # kept\n')


@pytest.mark.parametrize("text", [
    "a: &x 1", "a: *x", "a: !!python/object:os.system x", "a: 'open", "a: [1, 2", "a: b: c", "\ta: 1", "a: 1\n   b: 2",
    "a: 1\n---\nb: 2", "a: 1\nplain", "? a\n: b", "a: @x", "a:\n  - 1\n b: 2", 'a: "\\q"', "a: 'x' y",
    "a: " + "[" * 100, "%YAML 1.1\n---\na: 1"])
def test_yaml_reader_is_strict(text, monkeypatch):
    with pytest.raises(YamlError):
        _Reader(text).document()
    monkeypatch.setattr(loader, "_yaml", None)
    with pytest.raises(YamlError):
        read_yaml(text)


def test_deeply_nested_yaml_is_an_error_not_a_crash():
    with pytest.raises(YamlError):
        read_yaml("a: " + "[" * 200_000)


def _t(http, extra="", tags="x"):
    return f"id: t1\ninfo:\n  name: n\n  severity: low\n  tags: {tags}\n{extra}http:\n{http}"


OK = "  - path: ['{{BaseURL}}/']\n    matchers:\n      - type: status\n        status: [200]\n"


@pytest.mark.parametrize("text,reason", [
    ("a: [", "invalid YAML"), ("a: 1", "not a nuclei"), (_t(OK, "flow: 'http(1); if (x) { http(1) }'\n"), "flow needs JavaScript"), (_t(OK, "dns:\n  - name: x\n"), "dns protocol"),
    (_t(OK, "javascript:\n  - code: x\n"), "javascript protocol"), (_t(OK, tags="cve,dos"), "denial of service"),
    (_t(OK, "self-contained: true\n"), "self-contained"), (_t(OK, "newthing: 1\n"), "newthing"),
    (_t(OK + "    unsafe: true\n"), "unsafe"), (_t(OK + "    race: true\n"), "race"), (_t(OK + "    fuzzing: [a]\n"), "fuzzing"),
    (_t("  - path: ['{{BaseURL}}/']\n"), "no matcher"), (_t(OK.replace("200", "abc")), "malformed"),
    (_t(OK.replace("{{BaseURL}}/", "{{BaseURL}}/{{zip(1)}}")), "helper zip()"),
    (_t("  - path: [/]\n    matchers:\n      - type: regex\n        regex: ['(a+)+$']\n"), "nested quantifiers"),
    (_t("  - path: [/]\n    matchers:\n      - type: word\n        words: ['']\n"), "without a value"),
    (_t("  - path: [/]\n    matchers:\n      - type: binary\n        binary: ['ffd8ff']\n"), "raw bytes"),
    (_t("  - path: [/]\n    matchers:\n      - type: xpath\n        xpath: ['/a']\n"), "xpath"),
    (_t(OK + "    payloads:\n      p: /etc/passwd\n"), "payload file"),
    (_t("  - raw: [\"GET / HTTP/1.1\\nTransfer-Encoding: chunked\\n\\n0\"]\n    matchers:\n      - type: status\n        status: [200]\n"), "unsafe"),
])
def test_unsupported_templates_are_skipped_with_a_reason(text, reason):
    with pytest.raises(Skip, match=reason.replace("(", r"\(").replace(")", r"\)")):
        load_template(text)


def test_loaded_fields_and_risk():
    t = load_template(_t(OK, "variables:\n  a: 1\n"))
    assert (t.id, t.severity, t.tags, t.intrusive, t.state_changing) == ("t1", "low", ("x",), "", "")
    assert load_template(_t(OK).replace("low", "weird")).severity == "info"
    assert load_template(_t(OK, tags="Default-Login")).intrusive
    assert load_template(_t(OK + "      - type: dsl\n        dsl: ['duration>=4']\n")).intrusive == "time delay"
    assert load_template(_t(OK + "    method: POST\n")).state_changing == "POST"
    assert load_template(_t(OK + "    method: '{{m}}'\n")).state_changing
    assert load_template(_t(OK.replace("/'", "/{{interactsh-url}}'"))).uses_oob


def test_payload_files_stay_inside_the_folder(tmp_path):
    (tmp_path / "t" / "lists").mkdir(parents=True)
    (tmp_path / "outside.txt").write_text("secret\n")
    (tmp_path / "t" / "lists" / "p.txt").write_text("one\ntwo\n\n")
    (tmp_path / "t" / "link.txt").symlink_to(tmp_path / "outside.txt")
    root, path = (tmp_path / "t").resolve(), str(tmp_path / "t" / "a.yaml")
    t = load_template(_t(OK + "    payloads:\n      p: lists/p.txt\n"), path, root)
    assert [c["p"] for c in t.blocks[0].combinations()] == ["one", "two"]
    for bad in ("../outside.txt", "link.txt", str(tmp_path / "outside.txt")):
        with pytest.raises(Skip):
            load_template(_t(OK + f"    payloads:\n      p: {bad}\n"), path, root)


def test_hashes_use_the_exact_bytes_of_a_page():
    icon = b"\x00\x01\xff\xfe icon"
    page = Page.of(icon.decode("utf-8", "replace"), icon)
    assert ev("mmh3(base64_py(body))", body=page) == str(mmh3(base64.encodebytes(icon)))
    assert ev("md5(body)", body=page) == hashlib.md5(icon).hexdigest() and ev("len(body)", body=page) == len(icon)
    with pytest.raises(DslError, match="exact bytes"):
        ev("md5(body)", body=Page.of(page, b""))


@pytest.mark.parametrize("text,tree", [
    ("http(1)", 1), ("http(1) && http(2);\n", ("&&", 1, 2)), ("http( 1 )||http(2)&&http(3)", ("||", 1, ("&&", 2, 3))),
    ("(http(1) || http(2)) && http(3)", ("&&", ("||", 1, 2), 3)), ("http(1)\n  && http(2)\n  && http(3)", ("&&", ("&&", 1, 2), 3)),
])
def test_simple_flow_is_parsed(text, tree):
    assert parse_flow(text, 3) == tree


@pytest.mark.parametrize("text", [
    "http(4)", "http(0)", "http()", "http(1) http(2)", "http(1); http(2)", "http(1) &&", "(http(1)", "http(1))", "()", "&& http(1)",
    "http(1) & http(2)", "!http(1)", "http('a')", "set('a', 1)", "dns(1) && http(1)", "(" * 300 + "http(1)" + ")" * 300, ";"])
def test_other_flow_is_refused(text):
    with pytest.raises(Skip, match="flow"):
        parse_flow(text, 3)
