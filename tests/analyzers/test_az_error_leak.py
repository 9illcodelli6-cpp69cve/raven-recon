"""Passive error / stack-trace / debug-output detection (raven.analyzers.error_leak)."""
import json
import random
import time

import pytest

from raven.analyzers.base import MAX_EVIDENCE_CHARS, MAX_INPUT_CHARS, SEVERITIES, Signal
from raven.analyzers.error_leak import (
    ANALYZER,
    CATEGORIES,
    MAX_SIGNALS_PER_RULE,
    MAX_SIGNALS_TOTAL,
    RULES,
    Rule,
    scan_errors,
    summarize_errors,
)


def _kinds(signals):
    return {s.kind for s in signals}


def _one(signals, rule_id):
    found = [s for s in signals if s.kind == f"{ANALYZER}.{rule_id}"]
    assert found, f"no signal for {rule_id}; got {sorted(_kinds(signals))}"
    return found[0]


def _dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


JAVA_TRACE = (
    "java.lang.IllegalStateException: boom\n"
    "\tat com.acme.web.UserController.show(UserController.java:42)\n"
    "\tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:897)\n"
    "\tat org.apache.catalina.core.StandardWrapperValve.invoke(StandardWrapperValve.java:199)\n"
    "\tat org.apache.struts2.dispatcher.Dispatcher.serviceAction(Dispatcher.java:574)\n"
    "\tat java.base/java.lang.Thread.run(Thread.java:833)\n"
    "Caused by: org.hibernate.exception.SQLGrammarException: could not execute query\n"
    "\tat org.hibernate.loader.Loader.doList(Loader.java:2536)\n"
)

PYTHON_TRACE = (
    "Traceback (most recent call last):\n"
    '  File "/srv/app/venv/lib/python3.11/site-packages/django/core/handlers/base.py", line 197, in _get_response\n'
    "    response = wrapped_callback(request)\n"
    '  File "/srv/app/shop/views.py", line 12, in detail\n'
    "    return render(request, name)\n"
    "KeyError: 'name'\n"
)

PHPINFO = (
    "<html><head><title>phpinfo()</title></head><body>"
    '<h1 class="p">PHP Version 8.1.2</h1>'
    '<tr><td class="e">Server API </td><td class="v">FPM/FastCGI </td></tr>'
    '<tr><td class="e">Loaded Configuration File </td><td class="v">/etc/php/8.1/fpm/php.ini </td></tr>'
    '<tr><td class="e">DB_PASSWORD </td><td class="v">hunter2-prod-pass </td></tr>'
    "<h2>PHP License</h2></body></html>"
)

DJANGO_SETTINGS = (
    "<table><tr><td>ALLOWED_HOSTS</td><td class=\"code\"><pre>[]</pre></td></tr>\n"
    "<tr><td>DATABASES</td><td class=\"code\"><pre>{...}</pre></td></tr>\n"
    "<tr><td>INSTALLED_APPS</td><td class=\"code\"><pre>[...]</pre></td></tr>\n"
    "<tr><td>ROOT_URLCONF</td><td class=\"code\"><pre>&#x27;shop.urls&#x27;</pre></td></tr>\n"
    "<tr><td>SECRET_KEY</td><td class=\"code\"><pre>&#x27;dj-insecure-9f8e7d6c5b4a3f2e1d&#x27;</pre></td></tr>\n"
    "</table>"
)

# One body per rule: every rule in RULES must be reachable through its needles.
RULE_SAMPLES = {
    "java.exception": "java.lang.NullPointerException: Cannot invoke \"String.length()\"",
    "java.stack-frame": "\tat com.acme.Service.run(Service.java:17)",
    "java.tomcat-error-report": "<h1>HTTP Status 500 \u2013 Internal Server Error</h1>",
    "java.struts-devmode": "<title>Struts Problem Report</title>",
    "java.spring-whitelabel": "<h1>Whitelabel Error Page</h1>",
    "java.spring-error-json": (
        '{"timestamp":"2024-05-01T10:00:00.000+00:00","status":500,'
        '"error":"Internal Server Error","path":"/api/x"}'
    ),
    "java.spring-actuator": '{"activeProfiles":["prod"],"propertySources":[{"name":"server.ports"}]}',
    "python.traceback": PYTHON_TRACE,
    "python.stack-frame": PYTHON_TRACE,
    "python.exception": "<title>KeyError at /shop/7/</title>",
    "python.django-debug": (
        "You\u2019re seeing this error because you have <code>DEBUG = True</code> in your "
        "Django settings file."
    ),
    "python.django-settings": DJANGO_SETTINGS,
    "python.werkzeug-debugger": "<title>ZeroDivisionError // Werkzeug Debugger</title>",
    "php.error": (
        "<b>Warning</b>:  include(conf.php): failed to open stream in "
        "<b>/var/www/html/index.php</b> on line <b>12</b><br />"
    ),
    "php.uncaught": (
        "PHP Fatal error:  Uncaught Exception: nope in /var/www/html/a.php:3\n"
        "Stack trace:\n#0 {main}\n  thrown in /var/www/html/a.php on line 3"
    ),
    "php.laravel-ignition": '<script>window.ignite({"report":{"notifier":"Laravel Client"}})</script>',
    "php.symfony-profiler": '<a href="/_profiler/a1b2c3">profiler</a><div class="sf-toolbar">',
    "php.xdebug": "<table class='xdebug-error xe-warning' dir='ltr'>",
    "php.phpinfo": PHPINFO,
    "node.stack-frame": (
        "<pre>Error: boom<br> &nbsp; &nbsp;at Layer.handle [as handle_request] "
        "(/app/node_modules/express/lib/router/layer.js:95:5)</pre>"
    ),
    "node.runtime-error": "Error: ENOENT: no such file or directory, open 'config.json'",
    "node.express-default": "<body>\n<pre>Cannot GET /nope</pre>\n</body>",
    "ruby.exception": "<h1>ActiveRecord::RecordNotFound in UsersController#show</h1>",
    "ruby.rails-debug-page": "<title>Action Controller: Exception caught</title>",
    "ruby.stack-frame": "app/controllers/users_controller.rb:12:in `show'",
    "dotnet.ysod": "<h1>Server Error in '/' Application.<hr></h1>",
    "dotnet.developer-exception-page": (
        "<h1>An unhandled exception occurred while processing the request.</h1>"
    ),
    "dotnet.custom-errors-hint": "&lt;customErrors mode=&quot;Off&quot;/&gt;",
    "dotnet.iis-detailed-error": "<h3>HTTP Error 500.19 - Internal Server Error</h3>",
    "dotnet.exception": "System.NullReferenceException: Object reference not set to an instance",
    "dotnet.stack-frame": (
        "   at Acme.Web.HomeController.Index() in C:\\src\\Acme\\HomeController.cs:line 42"
    ),
    "go.panic": (
        "panic: runtime error: invalid memory address or nil pointer dereference\n"
        "goroutine 1 [running]:\nmain.main()\n"
    ),
    "go.stack-frame": "main.handler(...)\n\t/go/src/github.com/acme/api/main.go:42 +0x1d\n",
    "rust.panic": (
        "thread 'main' panicked at src/main.rs:4:5:\n"
        "called `Option::unwrap()` on a `None` value\n"
        "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace"
    ),
    "db.mysql": "You have an error in your SQL syntax; check the manual near ''1''' at line 1",
    "db.postgresql": 'ERROR:  syntax error at or near "\'" at character 34',
    "db.mssql": "Unclosed quotation mark after the character string ''.",
    "db.oracle": "ORA-00933: SQL command not properly ended",
    "db.sqlite": 'sqlite3.OperationalError: near "x": syntax error',
    "db.mongodb": "MongoServerError: E11000 duplicate key error collection: shop.users",
    "db.redis": "ReplyError: WRONGTYPE Operation against a key holding the wrong kind of value",
    "db.sql": "SQLSTATE[42000]: Syntax error or access violation: 1064",
    "template.jinja2": "jinja2.exceptions.UndefinedError: 'user' is undefined",
    "template.django": "TemplateSyntaxError at /hello/\nInvalid block tag on line 3: 'endfoo'",
    "template.twig": 'Unknown "foo" filter in "index.html.twig" at line 3.',
    "template.freemarker": "FreeMarker template error (DEBUG mode; use RETHROW in production!)",
    "template.velocity": "org.apache.velocity.exception.ParseErrorException: Encountered \"#end\"",
    "template.erb": "ActionView::Template::Error (undefined method `name' for nil:NilClass)",
    "template.handlebars": "Parse error on line 1:\n{{#if}}\n-----^\nExpecting 'ID', got 'CLOSE'",
    "template.thymeleaf": "org.thymeleaf.exceptions.TemplateProcessingException: Could not parse",
    "template.expression-language": "EL1008E: Property or field 'foo' cannot be found",
    "template.smarty": "Smarty error: [in index.tpl line 3]: syntax error",
    "template.mako": "mako.exceptions.SyntaxException: (SyntaxError) invalid syntax",
    "template.liquid": "Liquid syntax error (line 2): Unknown tag 'foo'",
    "xml.parser-error": "org.xml.sax.SAXParseException; lineNumber: 1; Content is not allowed in prolog.",
    "path.unix-home": "open /home/alice/projects/shop/config.yml: permission denied",
    "path.unix-system": "failed to read /var/www/html/includes/db.inc.php",
    "path.windows": "Could not find file 'C:\\inetpub\\wwwroot\\shop\\web.config'.",
    "net.private-ip": "upstream connect error: 10.20.30.40:8080 refused",
    "net.internal-hostname": "connect ECONNREFUSED db-primary.prod.internal:5432",
    "debug.graphql-stacktrace": (
        '{"errors":[{"message":"x","extensions":{"code":"INTERNAL_SERVER_ERROR",'
        '"exception":{"stacktrace":["Error: x","    at resolve (/app/src/schema.js:10:11)"]}}}]}'
    ),
    "cloud.aws-arn": "User: arn:aws:iam::123456789012:user/deploy-bot is not allowed",
    "cloud.aws-sdk-error": (
        "An error occurred (AccessDenied) when calling the GetObject operation: Access Denied"
    ),
    "cloud.aws-request-id": (
        "<Error><Code>AccessDenied</Code><Message>Access Denied</Message>"
        "<RequestId>7K2B9XJ4M1Q8ZT5V</RequestId></Error>"
    ),
    "cloud.gcp-error": "googleapi: Error 403: Permission denied on bucket, forbidden",
    "version.apache": "<address>Apache/2.4.41 (Ubuntu) Server at shop.example Port 443</address>",
    "version.nginx": "<hr><center>nginx/1.18.0 (Ubuntu)</center>",
    "version.tomcat": "<h3>Apache Tomcat/9.0.65</h3>",
    "version.jetty": '<a href="http://eclipse.org/jetty">Powered by Jetty:// 9.4.43.v20210629</a>',
    "version.iis": "Internet Information Services (IIS) 10.0 Detailed Error",
    "version.aspnet": "Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4330.0",
    "version.dotnet-framework": "Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4330.0",
    "version.php": "X-Powered-By: PHP/7.4.33",
    "version.django": "<th>Django Version:</th>\n<td>4.2.7</td>",
    "version.python": "<th>Python Version:</th>\n<td>3.11.6</td>",
    "version.werkzeug": "Werkzeug/2.3.7 Python/3.11.6",
    "version.laravel": "Laravel v9.52.16 (PHP v8.1.2)",
    "version.symfony": "Symfony 5.4.21 - Exception",
    "version.rails": "Rails version: 7.0.4.3",
    "version.ruby": "Ruby version: ruby 3.1.2",
    "version.nodejs": "Node.js v18.17.1",
    "version.spring-boot": " :: Spring Boot ::                (v2.7.5)",
    "version.jboss": "JBoss Web/7.0.17.Final - Error report",
    "version.glassfish": "GlassFish Server Open Source Edition  4.1.1",
    "version.lighttpd": "lighttpd/1.4.59",
    "version.passenger": "Phusion Passenger(R) 6.0.18",
    "version.openssl": "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16 Server at x Port 80",
    "version.postgresql": "PostgreSQL 13.4 on x86_64-pc-linux-gnu, compiled by gcc",
    "version.mssql": "Microsoft SQL Server 2019 (RTM) - 15.0.2000.5 (X64)",
    "version.mariadb": "Server version: 10.5.21-MariaDB-0+deb11u1",
    "version.oracle-db": "Oracle Database 19c Enterprise Edition Release 19.0.0.0.0 - Production",
}


# --------------------------------------------------------------------------- rule table

def test_every_rule_has_a_sample():
    assert set(RULE_SAMPLES) == {rule.id for rule in RULES}


@pytest.mark.parametrize("rule_id", sorted(RULE_SAMPLES))
def test_each_rule_fires_on_its_sample(rule_id):
    signal = _one(scan_errors(RULE_SAMPLES[rule_id]), rule_id)
    assert signal.analyzer == ANALYZER
    assert signal.detail["rule"] == rule_id
    assert signal.detail["technology"]
    assert signal.location == f"line:{signal.detail['line']}"
    assert signal.evidence


def test_rules_table_is_well_formed():
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert isinstance(rule, Rule)
        assert rule.category in CATEGORIES
        assert rule.severity in SEVERITIES
        assert 0.0 < rule.confidence < 1.0
        assert rule.needles and all(n == n.lower() and n for n in rule.needles)
        assert rule.technology and rule.references


def test_titles_are_factual_not_verdicts():
    for rule in RULES:
        lowered = rule.title.lower()
        assert "observed" in lowered
        assert "vulnerab" not in lowered and "exploit" not in lowered and "injectable" not in lowered


def test_rule_to_dict_is_json_serialisable():
    data = [rule.to_dict() for rule in RULES]
    assert json.loads(json.dumps(data))[0]["kind"].startswith(f"{ANALYZER}.")
    assert all(d["pattern"] and d["needles"] for d in data)


# --------------------------------------------------------------------------- stack traces

def test_java_trace_reports_frames_exception_and_framework_hints():
    signals = scan_errors(JAVA_TRACE, status=500)
    frame = _one(signals, "java.stack-frame")
    assert frame.detail["technology"] == "Java"
    assert {"Spring", "Hibernate", "Struts", "Tomcat"} <= set(frame.detail["frameworks"])
    assert frame.detail["category"] == "stack-trace"
    exception = _one(signals, "java.exception")
    assert "IllegalStateException" in exception.evidence
    assert exception.location == "line:1"


def test_java_frame_line_numbers_follow_the_body():
    signals = scan_errors("ok\nfine\n" + JAVA_TRACE)
    lines = sorted(s.detail["line"] for s in signals if s.kind.endswith("java.stack-frame"))
    assert lines[0] == 4
    assert lines == sorted(set(lines))


def test_json_escaped_java_trace_is_detected_on_one_line():
    body = json.dumps({"status": 500, "trace": JAVA_TRACE})
    assert "\n" not in body
    frame = _one(scan_errors(body), "java.stack-frame")
    assert frame.location == "line:1"
    assert frame.detail["offset"] > 0


def test_repeated_frames_are_deduplicated_with_a_count():
    frame = "\tat com.acme.Deep.recurse(Deep.java:9)\n"
    signals = [s for s in scan_errors(frame * 40) if s.kind.endswith("java.stack-frame")]
    assert len(signals) == 1
    assert signals[0].detail["occurrences"] == 40
    assert "suppressed" not in signals[0].detail


def test_signals_per_rule_are_capped_and_suppressed_is_reported():
    body = "".join(f"\tat com.acme.Svc.m{i}(Svc.java:{i})\n" for i in range(1, 31))
    signals = [s for s in scan_errors(body) if s.kind.endswith("java.stack-frame")]
    assert len(signals) == MAX_SIGNALS_PER_RULE
    assert all(s.detail["suppressed"] == 30 - MAX_SIGNALS_PER_RULE for s in signals)
    assert [s.detail["line"] for s in signals] == [1, 2, 3, 4, 5]


def test_max_per_rule_argument_is_honoured_and_sanitised():
    body = "".join(f"\tat com.acme.Svc.m{i}(Svc.java:{i})\n" for i in range(1, 11))
    count = lambda **kw: len([s for s in scan_errors(body, **kw) if s.kind.endswith("java.stack-frame")])
    assert count(max_per_rule=2) == 2
    assert count(max_per_rule=0) == 1
    assert count(max_per_rule="many") == MAX_SIGNALS_PER_RULE
    assert count(max_per_rule=10 ** 9) == 10


def test_python_traceback_with_django_hint_and_html_escaped_frames():
    signals = scan_errors(PYTHON_TRACE)
    assert "Django" in _one(signals, "python.traceback").detail["frameworks"]
    escaped = "File &quot;/srv/app/shop/views.py&quot;, line 12, in &lt;module&gt;"
    assert _one(scan_errors(escaped), "python.stack-frame").detail["technology"] == "Python"


def test_php_warning_html_and_plain_forms():
    html = _one(scan_errors(RULE_SAMPLES["php.error"]), "php.error")
    assert "on line" in html.evidence and html.detail["technology"] == "PHP"
    plain = "Notice: Undefined index: id in /var/www/wp-content/plugins/x/x.php on line 7"
    assert "WordPress" in _one(scan_errors(plain), "php.error").detail["frameworks"]


def test_node_express_trace_and_framework_hint():
    signal = _one(scan_errors(RULE_SAMPLES["node.stack-frame"]), "node.stack-frame")
    assert signal.detail["technology"] == "Node.js"
    assert signal.detail["frameworks"] == ["Express"]
    escaped = json.dumps({"stack": "Error: x\n    at run (C:\\app\\server.js:3:9)"})
    assert _one(scan_errors(escaped), "node.stack-frame")


def test_dotnet_yellow_screen_frames_and_custom_errors_hint():
    body = (
        "<h1>Server Error in '/shop' Application.</h1>\n"
        "<b>Exception Details: </b>System.Data.SqlClient.SqlException: Incorrect syntax near 'x'.\n"
        "   at System.Web.Mvc.Controller.Execute(RequestContext requestContext)\n"
        "<b>Version Information:</b> Microsoft .NET Framework Version:4.0.30319; "
        "ASP.NET Version:4.8.4330.0\n"
    )
    signals = scan_errors(body, status=500)
    kinds = _kinds(signals)
    for rule_id in ("dotnet.ysod", "dotnet.exception", "dotnet.stack-frame", "db.mssql",
                    "version.aspnet"):
        assert f"{ANALYZER}.{rule_id}" in kinds
    assert "ASP.NET MVC" in _one(signals, "dotnet.stack-frame").detail["frameworks"]
    assert _one(signals, "version.aspnet").detail["version"] == "4.8.4330.0"
    hint = _one(scan_errors(RULE_SAMPLES["dotnet.custom-errors-hint"]), "dotnet.custom-errors-hint")
    assert hint.severity == "info"


def test_go_and_rust_panics():
    go = scan_errors(RULE_SAMPLES["go.panic"] + "\t/go/pkg/mod/github.com/gin-gonic/gin@v1.9.1/context.go:174 +0x2b\n")
    assert _one(go, "go.panic").detail["technology"] == "Go"
    assert "Gin" in _one(go, "go.stack-frame").detail["frameworks"]
    rust = _one(scan_errors(RULE_SAMPLES["rust.panic"]), "rust.panic")
    assert rust.detail["technology"] == "Rust" and rust.location == "line:1"


def test_tomcat_style_frames_without_at_prefix_and_json_escaped_tabs():
    report = (
        "<pre>java.lang.NullPointerException\n\tcom.acme.Foo.bar(Foo.java:12)\n"
        "\tjavax.servlet.http.HttpServlet.service(HttpServlet.java:626)\n</pre>"
    )
    frames = [s for s in scan_errors(report) if s.kind.endswith("java.stack-frame")]
    assert [s.detail["line"] for s in frames] == [2, 3]
    escaped = json.dumps({"trace": "java.lang.Exception\n\tcom.acme.Foo.bar(Foo.java:12)"})
    assert _one(scan_errors(escaped), "java.stack-frame")


def test_plain_words_followed_by_parentheses_are_not_java_frames():
    body = "call foo.bar(baz) then see notes.txt(page 3) and Main.java for details"
    assert f"{ANALYZER}.java.stack-frame" not in _kinds(scan_errors(body))


def test_bare_base_exception_classes_are_recognised():
    assert _one(scan_errors("System.Exception: bad thing happened"), "dotnet.exception")
    assert _one(scan_errors("Caused by: java.lang.Error: boom"), "java.exception")
    same_class = "java.io.IOException: a\njava.io.IOException: b\n"
    merged = [s for s in scan_errors(same_class) if s.kind.endswith("java.exception")]
    assert len(merged) == 1 and merged[0].detail["occurrences"] == 2


# --------------------------------------------------------------------------- database / template / xml

@pytest.mark.parametrize("rule_id,technology", [
    ("db.mysql", "MySQL"), ("db.postgresql", "PostgreSQL"), ("db.mssql", "Microsoft SQL Server"),
    ("db.oracle", "Oracle"), ("db.sqlite", "SQLite"), ("db.mongodb", "MongoDB"),
    ("db.redis", "Redis"), ("db.sql", "SQL"),
])
def test_database_error_text_is_a_review_candidate_not_a_verdict(rule_id, technology):
    signal = _one(scan_errors(RULE_SAMPLES[rule_id]), rule_id)
    assert signal.detail["technology"] == technology
    assert signal.detail["category"] == "database-error"
    assert signal.title.endswith("database error text observed")
    assert "not a verdict" in signal.detail["note"]
    assert "candidate" in signal.detail["note"]
    assert signal.severity == "medium"


def test_database_error_codes_are_extracted():
    assert _one(scan_errors("ORA-01756: quoted string not properly terminated"),
                "db.oracle").detail["code"] == "ORA-01756"
    assert _one(scan_errors("SQLSTATE[23000]: Integrity constraint violation"),
                "db.sql").detail["code"] == "23000"


@pytest.mark.parametrize("body,rule_id", [
    ("Warning: mysqli_fetch_assoc() expects parameter 1 to be mysqli_result", "db.mysql"),
    ("Unknown column &#039;idx&#039; in &#039;where clause&#039;", "db.mysql"),
    ("PG::SyntaxError: ERROR:  syntax error at or near \"FROM\"", "db.postgresql"),
    ("ERROR:  relation \"userz\" does not exist", "db.postgresql"),
    ("[Microsoft][ODBC SQL Server Driver][SQL Server]Incorrect syntax near 'a'", "db.mssql"),
    ("Msg 102, Level 15, State 1, Line 1", "db.mssql"),
    ("SQLITE_ERROR: no such table: userz", "db.sqlite"),
    ("CastError: Cast to ObjectId failed for value \"1'\" at path \"_id\"", "db.mongodb"),
    ("ERR wrong number of arguments for 'get' command", "db.redis"),
    ("sqlalchemy.exc.ProgrammingError: (psycopg2.errors.SyntaxError)", "db.sql"),
    ("java.sql.SQLSyntaxErrorException: bad grammar", "db.sql"),
])
def test_database_error_variants(body, rule_id):
    assert _one(scan_errors(body), rule_id).detail["category"] == "database-error"


@pytest.mark.parametrize("body,rule_id,technology", [
    ("jinja2.exceptions.TemplateSyntaxError: unexpected '}'", "template.jinja2", "Jinja2"),
    ("Twig\\Error\\SyntaxError: Unexpected token", "template.twig", "Twig"),
    ("freemarker.core.InvalidReferenceException: The following has evaluated to null or missing",
     "template.freemarker", "FreeMarker"),
    ("Encountered \"<EOF>\" at tpl.vm[line 3, column 9]", "template.velocity", "Velocity"),
    ("app/views/users/show.html.erb:4:in `_app_views_users_show'", "template.erb", "ERB"),
    ("Error: Missing helper: \"foo\"", "template.handlebars", "Handlebars"),
])
def test_template_engine_errors(body, rule_id, technology):
    signal = _one(scan_errors(body), rule_id)
    assert signal.detail["technology"] == technology
    assert signal.detail["category"] == "template-error"
    assert "not a verdict" in signal.detail["note"]


@pytest.mark.parametrize("body,hint", [
    ("lxml.etree.XMLSyntaxError: Opening and ending tag mismatch: a line 1 and b", "libxml2"),
    ("xml.parsers.expat.ExpatError: not well-formed (invalid token): line 1, column 5", "Expat"),
    ("System.Xml.XmlException: Root element is missing.", ".NET System.Xml"),
    ("Warning: simplexml_load_string(): Entity: line 1: parser error", "PHP DOM/SimpleXML"),
    ("org.xml.sax.SAXParseException: DOCTYPE is disallowed when the feature is set", "Xerces/SAX"),
])
def test_xml_parser_errors_carry_parser_hint(body, hint):
    signal = _one(scan_errors(body), "xml.parser-error")
    assert signal.detail["category"] == "xml-error"
    assert hint in signal.detail["frameworks"]


# --------------------------------------------------------------------------- paths and addresses

def test_unix_home_path_redacts_the_username():
    signals = scan_errors("open /home/alice/projects/shop/config.yml: permission denied")
    signal = _one(signals, "path.unix-home")
    assert "/home/[user]/projects/shop/config.yml" in signal.evidence
    assert "alice" not in _dump(signals)


def test_macos_home_inside_python_frame_is_redacted_everywhere():
    body = 'Traceback (most recent call last):\n  File "/Users/carol.smith/dev/api/app.py", line 3, in <module>\n'
    signals = scan_errors(body)
    assert f"{ANALYZER}.python.stack-frame" in _kinds(signals)
    assert "carol.smith" not in _dump(signals)
    assert "/Users/[user]/dev/api/app.py" in _dump(signals)


@pytest.mark.parametrize("body", [
    "Could not find file 'C:\\Users\\dave.jones\\source\\repos\\Shop\\web.config'.",
    json.dumps({"error": "ENOENT C:\\Users\\dave.jones\\source\\repos\\Shop\\web.config"}),
])
def test_windows_user_path_redacts_the_username(body):
    signals = scan_errors(body)
    signal = _one(signals, "path.windows")
    assert "[user]" in signal.evidence and "source" in signal.evidence
    assert "dave.jones" not in _dump(signals)


@pytest.mark.parametrize("body", [
    '<a href="/home/about/team.html">About</a>',
    '<script src="/usr/share/app/main.js"></script>',
    '{"url": "/home/dashboard/overview"}',
    "see https://example.com/home/alice/profile for details",
    "background: url(/var/www/img/logo.png)",
])
def test_url_like_paths_are_not_reported_as_filesystem_paths(body):
    assert not {k for k in _kinds(scan_errors(body)) if ".path." in k}


@pytest.mark.parametrize("body", [
    "window.location = '/home/dashboard/main'", '{"route": "/home/news/today"}',
    "open /home/products/item-7.html failed",
])
def test_application_routes_under_home_are_not_home_directories(body):
    assert f"{ANALYZER}.path.unix-home" not in _kinds(scan_errors(body))


@pytest.mark.parametrize("body,shown", [
    ("cat: /home/erin/.ssh: Permission denied", "/home/[user]/.ssh"),
    ("LoadError in /home/erin/app.rb", "/home/[user]/app.rb"),
    ("no such file /export/home/erin/www/site/index.php", "/export/home/[user]/www/site/index.php"),
])
def test_home_directory_paths_are_reported_with_masked_user(body, shown):
    signals = scan_errors(body)
    assert shown in _one(signals, "path.unix-home").evidence
    assert "erin" not in _dump(signals)


def test_java_error_at_end_of_body_is_detected():
    assert _one(scan_errors("fatal: java.lang.OutOfMemoryError"), "java.exception")


@pytest.mark.parametrize("address", ["10.0.0.5", "10.255.255.254", "172.16.4.1", "172.31.255.1",
                                     "192.168.1.10"])
def test_rfc1918_addresses_are_reported(address):
    signal = _one(scan_errors(f"dial tcp {address}:5432: connect: connection refused"), "net.private-ip")
    assert signal.detail["value"] == address
    assert signal.detail["category"] == "internal-address"


@pytest.mark.parametrize("text", [
    "dial tcp 11.0.0.5:80", "host 172.15.0.1", "host 172.32.0.1", "host 192.169.1.1",
    "peer 8.8.8.8", "Windows build 10.0.19045.3570", "version 10.2.3.4 released",
    "v10.1.2.3", "10.999.1.1", "price 10.50 and 192.168", "110.10.0.1",
])
def test_public_addresses_and_version_numbers_are_not_private_ips(text):
    assert f"{ANALYZER}.net.private-ip" not in _kinds(scan_errors(text))


@pytest.mark.parametrize("host", [
    "db-primary.prod.internal", "ip-10-0-3-7.ec2.internal", "redis.default.svc.cluster.local",
    "build01.corp", "files.acme.corp", "nas.home.arpa:445",
])
def test_internal_hostnames_are_reported(host):
    signal = _one(scan_errors(f"getaddrinfo ENOTFOUND {host}"), "net.internal-hostname")
    assert signal.detail["value"] == host.split(":")[0]


@pytest.mark.parametrize("text", [
    "window.localStorage.getItem('x')", "this.local = 1;", "config.internal = true",
    "var a = settings.local;", "import x from './env.local.js'", "app.local", "toLocaleString",
])
def test_property_access_is_not_an_internal_hostname(text):
    assert f"{ANALYZER}.net.internal-hostname" not in _kinds(scan_errors(text))


def test_bare_internal_host_is_accepted_with_url_context():
    assert _one(scan_errors("proxy_pass http://backend.internal/api;"), "net.internal-hostname")


def test_two_addresses_on_one_line_are_two_signals():
    signals = [s for s in scan_errors("route 10.0.0.1 via 192.168.7.9 failed, retry 10.0.0.1")
               if s.kind.endswith("net.private-ip")]
    assert sorted(s.detail["value"] for s in signals) == ["10.0.0.1", "192.168.7.9"]
    assert {s.detail["value"]: s.detail["occurrences"] for s in signals}["10.0.0.1"] == 2


@pytest.mark.parametrize("text", [
    "userData.cache.local", "foo.bar.local = 3;", "a.b.internal(1)", "store.items.local==x",
])
def test_code_like_dotted_names_are_not_hostnames(text):
    assert f"{ANALYZER}.net.internal-hostname" not in _kinds(scan_errors(text))


# --------------------------------------------------------------------------- debug output

def test_phpinfo_page_is_one_aggregated_signal_with_markers():
    signals = scan_errors(PHPINFO)
    found = [s for s in signals if s.kind.endswith("php.phpinfo")]
    assert len(found) == 1
    assert len(found[0].detail["markers"]) >= 3
    assert found[0].severity == "medium"
    assert _one(signals, "version.php").detail["version"] == "8.1.2"


def test_single_phpinfo_marker_is_not_enough():
    assert f"{ANALYZER}.php.phpinfo" not in _kinds(scan_errors("call phpinfo() to print PHP License"))


def test_django_settings_dump_needs_several_setting_names():
    signal = _one(scan_errors(DJANGO_SETTINGS), "python.django-settings")
    assert {"SECRET_KEY", "DATABASES", "INSTALLED_APPS"} <= set(signal.detail["markers"])
    assert f"{ANALYZER}.python.django-settings" not in _kinds(scan_errors("set SECRET_KEY and DATABASES"))


def test_werkzeug_debugger_is_high_priority_and_its_secret_is_masked():
    body = (
        "<title>NameError // Werkzeug Debugger</title>\n<script>\n"
        '  var CONSOLE_MODE = false, EVALEX = true, SECRET = "Xk29fPq81LmZ7tYw4sQa";\n</script>'
    )
    signals = scan_errors(body)
    signal = _one(signals, "python.werkzeug-debugger")
    assert signal.severity == "high"
    assert "Xk29fPq81LmZ7tYw4sQa" not in _dump(signals)


def test_spring_actuator_and_whitelabel():
    index = '{"_links":{"self":{"href":"http://h/actuator"},"env":{"href":"http://h/actuator/env"}}}'
    assert _one(scan_errors(index), "java.spring-actuator").detail["technology"] == "Spring Boot"
    assert f"{ANALYZER}.java.spring-actuator" not in _kinds(scan_errors('{"contextPath":"/","configprops":1}'))
    assert _one(scan_errors(RULE_SAMPLES["java.spring-whitelabel"]), "java.spring-whitelabel")


def test_graphql_extensions_stacktrace():
    signal = _one(scan_errors(RULE_SAMPLES["debug.graphql-stacktrace"]), "debug.graphql-stacktrace")
    assert signal.detail["technology"] == "GraphQL"
    assert "Apollo Server" in signal.detail["frameworks"]
    plain = '{"errors":[{"message":"Cannot query field","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}'
    assert f"{ANALYZER}.debug.graphql-stacktrace" not in _kinds(scan_errors(plain))


def test_aws_error_redacts_the_account_id_partially():
    body = (
        "An error occurred (AccessDenied) when calling the AssumeRole operation: User: "
        "arn:aws:sts::123456789012:assumed-role/api-prod/i-0abc is not authorized to perform: "
        "sts:AssumeRole on resource: arn:aws:iam::210987654321:role/admin "
        "(RequestId: 4f0c2b1e-9d3a-4b7e-8a11-2f6d5c9e1a00)"
    )
    signals = scan_errors(body, status=403)
    arn = _one(signals, "cloud.aws-arn")
    assert arn.detail["account_id"] == "********9012"
    assert arn.detail["service"] == "sts"
    assert _one(signals, "cloud.aws-sdk-error").detail["code"] == "AccessDenied"
    dumped = _dump(signals)
    assert "123456789012" not in dumped and "210987654321" not in dumped
    assert "********9012" in dumped and "4f0c2b1e-9d3a" in dumped


def test_gcp_error_masks_project_number():
    body = 'googleapi: Error 403: Permission denied on resource projects/987654321098/secrets/api-key'
    signals = scan_errors(body)
    assert _one(signals, "cloud.gcp-error").detail["technology"] == "GCP"
    assert "987654321098" not in _dump(signals)


def test_version_strings_are_info_with_version_detail():
    signals = scan_errors(RULE_SAMPLES["version.apache"] + "\n" + RULE_SAMPLES["version.nginx"])
    apache = _one(signals, "version.apache")
    assert apache.severity == "info" and apache.detail["version"] == "2.4.41"
    assert _one(signals, "version.nginx").detail["version"] == "1.18.0"
    assert f"{ANALYZER}.version.apache" not in _kinds(scan_errors("we run Apache/2.4.41 in the lab"))


# --------------------------------------------------------------------------- redaction

@pytest.mark.parametrize("body,secret", [
    ("SQLSTATE[HY000] [2002] connect to mysql://shop:S3cr3tPassw0rd!@10.1.2.3:3306/shop failed",
     "S3cr3tPassw0rd!"),
    ("ORA-01017: invalid username/password; password=Winter2024Rocks logon denied", "Winter2024Rocks"),
    ('{"error":"SQLSTATE[28000]","db":{"user":"app","password":"p@ss w0rd with spaces"}}',
     "p@ss w0rd with spaces"),
    ("java.lang.IllegalStateException: bad Authorization: Bearer abcDEF123456ghiJKL789", "abcDEF123456ghiJKL789"),
    ("Traceback (most recent call last): Cookie: sessionid=9f8e7d6c5b4a39281706; csrftoken=AbCdEf123456",
     "9f8e7d6c5b4a39281706"),
    ("System.InvalidOperationException: Server=db;User Id=sa;Password=Sup3rS3cretPwd;", "Sup3rS3cretPwd"),
    ("java.lang.RuntimeException: api_key = 'sk_" "live_51HxYzAbCdEfGhIj' rejected", "sk_" "live_51HxYzAbCdEfGhIj"),
    ("ORA-00942 token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlLXZhbHVl seen",
     "eyJzdWIiOiIxMjM0NTYifQ"),
    ("An error occurred (InvalidClientTokenId) when calling the X operation: AK" "IAIOSFODNN7EXAMPLE",
     "AK" "IAIOSFODNN7EXAMPLE"),
])
def test_secrets_never_reach_the_output(body, secret):
    signals = scan_errors(body, status=500)
    assert signals
    assert secret not in _dump(signals)
    assert secret not in json.dumps(summarize_errors(signals))


def test_phpinfo_environment_secret_is_masked_in_evidence():
    body = PHPINFO.replace("<title>phpinfo()</title></head><body>", "").replace(
        '<h1 class="p">PHP Version 8.1.2</h1>', "")
    padded = '<tr><td class="e">DB_PASSWORD </td><td class="v">hunter2-prod-pass </td></tr>' + body
    assert "hunter2-prod-pass" not in _dump(scan_errors(padded))
    assert "hunter2-prod-pass" not in _dump(scan_errors(PHPINFO))
    assert "dj-insecure-9f8e7d6c5b4a3f2e1d" not in _dump(scan_errors(DJANGO_SETTINGS))


def test_long_secret_cut_by_the_excerpt_window_is_still_masked():
    secret = "Zq9" + "A7b" * 200
    body = "x" * 50 + f" ORA-00933: SQL command not properly ended secret={secret} tail"
    signals = scan_errors(body)
    assert _one(signals, "db.oracle")
    assert "A7bA7bA7b" not in _dump(signals)


def test_secret_before_the_match_on_a_long_line_does_not_leak():
    secret = "s3cr3t-" + "Q9z" * 40
    body = "x" * 300 + " password=" + secret + " ORA-00933: SQL command not properly ended"
    signals = scan_errors(body)
    assert _one(signals, "db.oracle").evidence.startswith("ORA-00933")
    assert "Q9zQ9z" not in _dump(signals)


def test_quoted_secret_with_spaces_straddling_the_excerpt_start_is_masked_whole():
    phrase = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november"
    body = "y" * 300 + ' {"password": "' + phrase + '"} ORA-00933: SQL command not properly ended'
    signals = scan_errors(body)
    assert _one(signals, "db.oracle")
    dumped = _dump(signals)
    for word in ("bravo", "golf", "kilo", "november"):
        assert word not in dumped


def test_private_key_block_is_never_quoted():
    body = (
        "java.lang.IllegalStateException: bad key -----BEGIN RSA PRIVATE KEY-----"
        "MIIEowIBAAKCAQEAxYzKeyMaterial0123456789abcdef-----END RSA PRIVATE KEY-----"
    )
    signals = scan_errors(body)
    assert signals and "MIIEowIBAAKCAQEAxYz" not in _dump(signals)


def test_non_secret_error_words_are_left_readable():
    signal = _one(scan_errors("jinja2.exceptions.TemplateSyntaxError: expected token ':', got '}'"),
                  "template.jinja2")
    assert "expected token ':', got '}'" in signal.evidence


SECRET_FORMATS = [
    "password={s}", '"password":"{s}"', "pwd: {s}", "Authorization: Bearer {s}",
    "mysql://app:{s}@10.0.0.5/db", "redis://:{s}@cache.prod.internal:6379/0", "Cookie: sid={s}",
    "api_key='{s}'", '<td class="e">DB_PASSWORD </td><td class="v">{s} </td>', "SECRET_KEY = '{s}'",
    'client_secret => "{s}"', "X-Api-Key: {s}", "access_token={s}&x=1", "Password={s};",
    '\\"token\\":\\"{s}\\"', "&quot;secret&quot;: &quot;{s}&quot;", "'password' => '{s}',",
]
SECRET_TRIGGERS = [
    "ORA-00933: SQL command not properly ended", "\tat com.acme.A.b(A.java:1)", "10.1.2.3",
    'File "/srv/app/x.py", line 3, in f', "/home/bob/app/config/settings.yml", "SQLSTATE[HY000]",
    "C:\\Users\\bob\\app\\web.config", "arn:aws:iam::123456789012:role/x",
]
SECRET_GAPS = ["", " ", "; ", " " + "w " * 40, "x" * 150 + " ", "\n", " (", '", "', "<br>", "\t"]


def test_labelled_secrets_of_any_length_and_position_never_leak():
    rng = random.Random(20240501)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    for _ in range(400):
        secret = "Zx9" + "".join(rng.choice(alphabet) for _ in range(rng.choice([9, 30, 250, 700])))
        parts = [rng.choice(SECRET_FORMATS).format(s=secret), rng.choice(SECRET_TRIGGERS)]
        rng.shuffle(parts)
        body = rng.choice(SECRET_GAPS) + parts[0] + rng.choice(SECRET_GAPS) + parts[1] + rng.choice(SECRET_GAPS)
        if rng.random() < 0.3:
            body = "filler " * rng.randint(1, 80) + body
        dumped = _dump(scan_errors(body, status=500))
        tail = secret[4:]   # redact() may keep the first four characters
        assert secret not in dumped, body[:200]
        assert not any(tail[i:i + 12] in dumped for i in range(0, len(tail) - 11, 5)), body[:200]
        assert "bob" not in dumped and "123456789012" not in dumped, body[:200]


# --------------------------------------------------------------------------- status, content type, ordering

def test_error_status_raises_confidence_only_slightly():
    base = _one(scan_errors(JAVA_TRACE), "java.stack-frame")
    ok = _one(scan_errors(JAVA_TRACE, status=200), "java.stack-frame")
    err = _one(scan_errors(JAVA_TRACE, status=500), "java.stack-frame")
    assert base.confidence == ok.confidence
    assert 0 < err.confidence - ok.confidence <= 0.06
    assert err.detail["status"] == 500 and "status" not in base.detail
    assert _kinds(scan_errors(JAVA_TRACE)) == _kinds(scan_errors(JAVA_TRACE, status=500))


@pytest.mark.parametrize("status", [500, 503, 404, "500"])
def test_error_status_alone_creates_no_signal(status):
    assert scan_errors("<html><body><h1>Something went wrong</h1></body></html>", status=status) == []


@pytest.mark.parametrize("status", ["abc", -1, 99999, True, 3.7, object(), [], b"500"])
def test_malformed_status_is_tolerated(status):
    signals = scan_errors(JAVA_TRACE, status=status)
    assert f"{ANALYZER}.java.stack-frame" in _kinds(signals)


def test_static_assets_lose_confidence():
    body = 'throw new Error("You must pass a string or Handlebars AST to Handlebars.compile")'
    plain = _one(scan_errors(body), "template.handlebars")
    by_type = _one(scan_errors(body, content_type="application/javascript; charset=utf-8"),
                   "template.handlebars")
    by_url = _one(scan_errors(body, url="https://cdn.example/static/vendor.min.js?v=3#x"),
                  "template.handlebars")
    assert by_type.confidence < plain.confidence and by_url.confidence == by_type.confidence
    assert by_type.detail["static_asset"] is True and "static_asset" not in plain.detail


def test_output_is_deterministic_and_priority_ordered():
    body = JAVA_TRACE + PYTHON_TRACE + RULE_SAMPLES["db.mysql"] + "\n" + RULE_SAMPLES["version.nginx"]
    first, second = scan_errors(body, status=500), scan_errors(body, status=500)
    assert _dump(first) == _dump(second)
    ranks = [SEVERITIES.index(s.severity) for s in first]
    assert ranks == sorted(ranks, reverse=True)
    assert first[0].kind == f"{ANALYZER}.db.mysql"


def test_signals_are_valid_bounded_and_json_serialisable():
    body = JAVA_TRACE + PYTHON_TRACE + PHPINFO + "\n".join(RULE_SAMPLES.values())
    signals = scan_errors(body, status=500, content_type="text/html", url="https://t.example/x")
    assert len(signals) <= MAX_SIGNALS_TOTAL
    for signal in signals:
        assert isinstance(signal, Signal)
        assert len(signal.evidence) <= MAX_EVIDENCE_CHARS
        assert "\n" not in signal.evidence
        assert 0.0 < signal.confidence < 1.0
        assert signal.detail["occurrences"] >= 1
    assert json.loads(_dump(signals))


# --------------------------------------------------------------------------- hostile and malformed input

@pytest.mark.parametrize("body", [None, "", "   \n\t ", b"", bytearray()])
def test_empty_bodies_give_no_signals(body):
    assert scan_errors(body) == []


@pytest.mark.parametrize("body", [12345, 3.14, ["a"], {"a": 1}, object()])
def test_non_text_bodies_do_not_crash(body):
    assert isinstance(scan_errors(body), list)


@pytest.mark.parametrize("content_type,url", [
    (None, None), (b"text/html", b"https://t.example/a"), (17, ["x"]), ("x" * 100_000, "y" * 100_000),
    ("text/html\x00; charset=\ud800", "https://t.example/\x00?q=\ud800"),
])
def test_odd_content_type_and_url_values_are_tolerated(content_type, url):
    signals = scan_errors(JAVA_TRACE, status=500, content_type=content_type, url=url)
    assert f"{ANALYZER}.java.stack-frame" in _kinds(signals)
    assert all("static_asset" not in s.detail for s in signals)


def test_lone_surrogates_and_bidi_controls_do_not_break_output():
    body = "\ud800\u202e ORA-00933: SQL command not properly ended \udfff\u2066"
    signals = scan_errors(body)
    assert _one(signals, "db.oracle").detail["code"] == "ORA-00933"
    assert json.loads(_dump(signals))


def test_bytes_bodies_including_invalid_utf8_are_scanned():
    body = b"\xff\xfe\x00junk\n" + JAVA_TRACE.encode() + b"\x80\x81"
    signal = _one(scan_errors(body), "java.stack-frame")
    assert signal.detail["line"] == 3


def test_control_characters_never_reach_evidence():
    body = "\x00\x1b[31m ORA-00933\x1b[0m: SQL command\x07 not properly ended\x00"
    signal = _one(scan_errors(body), "db.oracle")
    assert all(ch.isprintable() for ch in signal.evidence)


def test_unicode_that_changes_length_when_lowercased_keeps_offsets():
    prefix = "\u0130" * 50 + "\n"
    assert len(prefix.lower()) != len(prefix)
    signal = _one(scan_errors(prefix + "x ORA-00942: table or view does not exist"), "db.oracle")
    assert signal.detail["line"] == 2
    assert signal.evidence.startswith("x ORA-00942")


def test_text_beyond_the_input_ceiling_is_ignored():
    body = "a" * MAX_INPUT_CHARS + "\nORA-00933: SQL command not properly ended"
    assert scan_errors(body) == []


@pytest.mark.parametrize("body", [
    "<html><head><title>Shop</title></head><body><p>Welcome back. Your order has shipped.</p></body></html>",
    '{"status":"ok","items":[{"id":1,"name":"Blue chair","price":10.5}],"error":null}',
    "An error occurred. Please try again later or contact support at help@example.com.",
    "function at(a){return a.at(0)} // at the end of the line: nothing",
    "The exception to the rule: errors in tables don't exist at 10 o'clock on line one.",
])
def test_benign_bodies_give_no_signals(body):
    assert scan_errors(body) == []


def test_one_megabyte_of_hostile_near_matches_is_fast():
    chunks = [
        "at com.a.b.c.d.e(", " in /var/www/" + "a" * 200 + " on line x ", "File \"/x/" + "y" * 250,
        "Exception: java.lang." + "a." * 20, "10.10.10.", "a.b.c.d.e.f.g.local-",
        "Warning: " * 5, "C:\\" + "seg\\" * 14, "\"extensions\":{" + "\"a\":1," * 40,
        "password=" + "Q" * 300, " at Object.<anonymous> (/app/" + "z" * 255, "ORA-1234",
        "Unknown column " + "c" * 90, "arn:aws:iam::12345678901:", "/home/" + "u" * 70 + "/",
        "near \"" + "n" * 90, "Encountered \"" + "e" * 90 + " at " + "f" * 170, ".rb:12:in",
    ]
    unit = "\n".join(chunks) + "\n"
    body = unit * (1_000_000 // len(unit) + 1)
    assert len(body) >= 1_000_000
    started = time.perf_counter()
    signals = scan_errors(body, status=500)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"scan took {elapsed:.2f}s"
    assert len(signals) <= MAX_SIGNALS_TOTAL


def test_one_megabyte_of_real_matches_stays_capped_and_fast():
    body = (JAVA_TRACE + PYTHON_TRACE + RULE_SAMPLES["db.mysql"] + "\n10.1.2.3 db.prod.internal\n")
    body = body * (1_000_000 // len(body) + 1)
    started = time.perf_counter()
    signals = scan_errors(body)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"scan took {elapsed:.2f}s"
    per_kind = {}
    for signal in signals:
        per_kind[signal.kind] = per_kind.get(signal.kind, 0) + 1
    assert max(per_kind.values()) <= MAX_SIGNALS_PER_RULE


# --------------------------------------------------------------------------- summary

def test_summary_lists_technologies_categories_and_candidates():
    body = JAVA_TRACE + RULE_SAMPLES["db.mysql"] + "\n" + RULE_SAMPLES["version.nginx"] + "\n" + \
        RULE_SAMPLES["template.jinja2"]
    signals = scan_errors(body, status=500)
    summary = summarize_errors(signals)
    assert summary["total"] == len(signals)
    assert {"Java", "MySQL", "nginx", "Jinja2", "Spring", "Hibernate"} <= set(summary["technologies"])
    assert {"Spring", "Hibernate"} <= set(summary["frameworks"])
    assert summary["categories"]["stack-trace"] >= 2
    assert summary["categories"]["database-error"] >= 1
    assert summary["versions"] == {"nginx": ["1.18.0"]}
    assert summary["highest_severity"] == "medium"
    assert summary["review_candidates"] == ["database-error", "template-error"]
    assert sum(summary["severities"].values()) == summary["total"]
    assert json.loads(json.dumps(summary)) == summary


def test_summary_accepts_dict_form_and_ignores_foreign_or_malformed_items():
    signals = scan_errors(RULE_SAMPLES["db.oracle"])
    foreign = Signal(analyzer="csp", kind="csp.x", title="X", detail={"technology": "Nope", "category": "stack-trace"})
    mixed = [s.to_dict() for s in signals] + [foreign, None, 7, "text", {"analyzer": ANALYZER, "detail": "bad"},
                                               {"analyzer": ANALYZER, "severity": "bogus", "detail": {"technology": 5}}]
    summary = summarize_errors(mixed)
    assert summary["total"] == len(signals) + 2
    assert summary["technologies"] == ["Oracle"]
    assert "Nope" not in json.dumps(summary)


@pytest.mark.parametrize("value", [None, [], (), "ORA-00933", b"x", {"a": 1}, iter(())])
def test_summary_of_nothing_is_empty_and_stable(value):
    summary = summarize_errors(value)
    assert summary["total"] == 0 and summary["technologies"] == [] and summary["categories"] == {}
    assert summary["highest_severity"] == "" and summary["review_candidates"] == []
