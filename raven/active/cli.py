"""Command line of the active engine: ``python -m raven.active`` or ``raven active``.

    python -m raven.active scan --scope app.example.com https://app.example.com/search?q=1
    python -m raven.active scan --scope "*.example.com" --import api.har --md report.md
    python -m raven.active checks
    python -m raven.active <tool> --help

Every command that sends traffic needs ``--scope``. Nothing outside it is contacted.
"""
from __future__ import annotations

import argparse
import json
import re
import signal
import sys
import threading
from pathlib import Path

from ..analysis import clean
from . import registry
from .engine import ScanOptions, Scanner, ScanReport, merge_findings
from .http import Client, stop_on_signal
from .loginguard import ATTEMPTS, LoginGuard
from .routes.sources import SourceMap, line as source_line
from .session import BoundRawSender, Session, coerce_params, named_targets

DEFAULT_RATE = 5.0
DEFAULT_BUDGET = 2000
MAX_BODY = 5_000_000                    # JavaScript bundles and source maps are large
RISK_FLAGS = {"intrusive": "intrusive", "state-changing": "state_changing"}
# Terminal controls (C0, DEL, C1), direction overrides and lone surrogates in text a target wrote.
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def _header(text: str) -> tuple:
    name, sep, value = text.partition(":")
    if not sep or not name.strip() or any(c in text for c in "\r\n"):
        raise argparse.ArgumentTypeError("use 'Name: value'")
    return name.strip(), value.strip()


def _identity(text: str) -> tuple:
    label, sep, rest = text.partition("=")
    if not sep or not label.strip():
        raise argparse.ArgumentTypeError("use 'label=Header: value'")
    return label.strip(), _header(rest)


def _labelled(text: str) -> tuple:
    label, sep, path = text.partition("=")
    if not sep or not label.strip() or not path.strip():
        raise argparse.ArgumentTypeError("use 'label=FILE'")
    return label.strip(), Path(path.strip())


def _common(p: argparse.ArgumentParser, target: bool = True, limits: bool = True) -> None:
    if target:
        g = p.add_argument_group("target and limits")
        g.add_argument("--scope", action="append", default=[], metavar="HOST[:PORT]",
                       help="in-scope host or quoted wildcard; repeat for more (required)")
        g.add_argument("--exclude", action="append", default=[], metavar="HOST", help="host to leave out of scope")
        g.add_argument("--allow-private", action="store_true", help="allow private/loopback targets (your own lab only)")
        g.add_argument("-H", "--header", action="append", type=_header, default=[], metavar="'Name: value'",
                       help="header sent with every request; a session or key goes only to the hosts you name "
                            "(targets and --scope entries without a wildcard)")
        g.add_argument("--session-all-hosts", action="store_true",
                       help="send session headers to every in-scope host, also those a wildcard or a crawl adds")
        g.add_argument("--identity", action="append", type=_identity, default=[], metavar="LABEL='Name: value'",
                       help="second test account for access-control checks; repeat a label to add headers")
        g.add_argument("--identity-login", action="append", type=_labelled, default=[], metavar="LABEL=RECIPE",
                       help="login recipe (JSON) of that account: signs it in and again when its session ends")
        g.add_argument("--identity-file", action="append", type=_labelled, default=[], metavar="LABEL=FILE",
                       help="browser state (JSON) or HAR of that account, exported after you signed in by hand")
        g.add_argument("--login", type=Path, metavar="RECIPE", help="login recipe (JSON) for your own test account: keeps its session alive")
        g.add_argument("--rate", type=float, default=DEFAULT_RATE if limits else None, help="requests per second per host" + (f" (default {DEFAULT_RATE:g})" if limits else ""))
        g.add_argument("--budget", type=int, default=DEFAULT_BUDGET if limits else None, help="maximum requests" + (f" (default {DEFAULT_BUDGET})" if limits else ""))
        g.add_argument("--timeout", type=float, default=15.0)
        g.add_argument("--allow", action="append", choices=[*sorted(RISK_FLAGS), *(() if limits else ("graphql-read",))], default=[],
                       help="also run checks of this risk class" + ("" if limits else "; graphql-read: Auto may send a GraphQL query by POST, "
                            "one at a time and never a mutation"))
        if limits:                       # not for the autopilot: Auto never guesses a login
            g.add_argument("--login-attempts", type=int, default=ATTEMPTS, metavar="N",
                           help=f"refused logins per account after which no more are sent (default {ATTEMPTS})")
            g.add_argument("--fuzz-login", action="store_true",
                           help="let checks change the password, code or account name of a login request (use an account you can lose)")
        g.add_argument("--resolver", action="append", metavar="IP", help="DNS server for name lookups (default: the system's)")
        g.add_argument("--oob-server", metavar="HOST", help="interactsh server you chose, for blind checks (off by default)")
        g.add_argument("--oob-token", metavar="TOKEN", help="token of a self-hosted interactsh server")
    out = p.add_argument_group("output")
    out.add_argument("--json", type=Path, metavar="FILE", help="write the full result as JSON ('-' for stdout)")
    out.add_argument("--md", type=Path, metavar="FILE", help="write a Markdown report")
    out.add_argument("--sarif", type=Path, metavar="FILE", help="write SARIF")
    out.add_argument("-q", "--quiet", action="store_true", help="no progress lines")


def _ledger_option(p) -> None:
    p.add_argument("--ledger", type=Path, metavar="DIR", help="keep the findings of all runs in this folder and say which are new, seen before or back")


def _enter(args, findings, verdicts=(), quiet=()) -> list:
    """Findings left to show after this run was entered into the operator's ledger, if there is one."""
    if not args.ledger:
        return findings
    from .ledger import update
    try:
        for line in update(args.ledger, findings, verdicts, quiet):
            print(line, file=sys.stderr)
    except Exception as exc:                 # a damaged database must not cost the results of a long run
        print(f"ERROR: the ledger {args.ledger} was not updated: {clean(exc, 200)}", file=sys.stderr)
    return [f for f in findings if f.detail.get("ledger", {}).get("ledger") != "dismissed"]


def _flag(name: str) -> str:
    return "--" + name.replace("_", "-")


def add_commands(sub) -> None:
    scan = sub.add_parser("scan", help="test the URLs or requests you give it")
    scan.add_argument("targets", nargs="*", metavar="URL")
    scan.add_argument("--import", dest="imports", action="append", type=Path, default=[], metavar="FILE",
                      help="HAR, OpenAPI, Postman, Burp XML, curl command or URL list")
    scan.add_argument("--base-url", default="", help="server to use for an OpenAPI file without one")
    scan.add_argument("--crawl", action="store_true", help="crawl the targets first and scan what is found")
    scan.add_argument("--check", action="append", default=[], metavar="ID", help="run only this check")
    scan.add_argument("--tag", action="append", default=[], metavar="TAG", help="run only checks with this tag")
    scan.add_argument("--skip", action="append", default=[], metavar="ID", help="leave this check out")
    scan.add_argument("--headers-too", action="store_true", help="also test common request headers as input")
    scan.add_argument("--no-passive", action="store_true", help="do not run the passive analyzers")
    scan.add_argument("--workers", type=int, default=4)
    scan.add_argument("--coverage", type=Path, metavar="FILE",
                      help="keep what was tested in this file: tests that were clean are not sent again, so the next scan goes on "
                           "where this one ended. One file per account")
    scan.add_argument("--retest", action="store_true", help="with --coverage: send everything again, still write the file")
    scan.add_argument("--oob-wait", type=float, default=10.0, metavar="SECONDS",
                      help="how long to wait for out-of-band callbacks at the end (default 10)")
    _common(scan)
    _ledger_option(scan)
    from ..autopilot import cli as autopilot
    auto = sub.add_parser("auto", help=autopilot.HELP, description=autopilot.__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    autopilot.add_arguments(auto)
    _common(auto, limits=False)
    from ..mcp_server import cli as mcp_server
    serve = sub.add_parser("serve-mcp", help=mcp_server.HELP, description=mcp_server.__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mcp_server.add_arguments(serve)
    found = sub.add_parser("skills", help="search RAVEN's skill library, or print one skill")
    found.add_argument("query", nargs="*", help="words to look for, or the exact name of a skill")
    found.add_argument("--pack", default="", help="only this pack")
    checks = sub.add_parser("checks", help="list the checks")
    checks.add_argument("--json", action="store_true", dest="as_json")
    for name, mod in sorted(registry.tools().items()):
        p = sub.add_parser(name, help=mod.HELP, description=(mod.__doc__ or mod.HELP).split("\n\n")[0])
        for prm in mod.PARAMS:
            positional = prm.required and not prm.file and prm.kind not in ("bool", "list")
            opts = {"help": prm.help + (" (file)" if prm.file else ""), "default": None}
            if prm.kind == "bool":
                p.add_argument(_flag(prm.name), dest=prm.name, action=argparse.BooleanOptionalAction, **opts)
                continue
            if prm.kind == "list" and not prm.file:
                opts["action"] = "append"
            if prm.kind == "choice":
                opts["choices"] = prm.choices
            if positional:
                opts.pop("default")
                p.add_argument(prm.name, **opts)
            else:
                p.add_argument(_flag(prm.name), dest=prm.name, required=prm.required,
                               metavar="FILE" if prm.file else None if prm.kind == "choice" else prm.kind.upper(), **opts)
        _common(p, getattr(mod, "NEEDS_TARGET", True))
        _ledger_option(p)
    book = sub.add_parser("ledger", help="findings over several runs: new, seen before, gone, back, dismissed")
    book.add_argument("folder", type=Path, metavar="DIR", help="the folder you gave to --ledger, or a workspace of the app")
    book.add_argument("--dismiss", default="", metavar="ID", help="not a problem: later runs no longer show this finding")
    book.add_argument("--note", default="", help="why, for --dismiss")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="raven active", description="Scope-bound active testing (authorised targets only)")
    add_commands(root.add_subparsers(dest="active_command", required=True))
    return root


def _scope(args):
    from ..scope import Scope
    rules, ports = [], [80, 443]
    for item in args.scope:
        host, sep, port = item.strip().rpartition(":")
        if sep and port.isdigit() and host and not host.endswith(":"):
            item = host.strip("[]")
            if int(port) not in ports:
                ports.append(int(port))
        rules.append(item.strip())
    if not rules:
        raise ValueError("--scope is required: name the hosts the program lets you test")
    return Scope(include=rules, exclude=list(args.exclude), ports=ports)


def build_session(args, log, scope=None, allow=()) -> Session:
    """``scope``: a guarded scope to use instead of the one in ``args``; ``allow``: its risk classes."""
    from ..sec_ai.cli import make_sender
    from .dns import Resolver
    from ..security.redaction import register_secret
    from .evidence import _Mask
    from .http import is_credential
    scope = scope or _scope(args)
    stop = threading.Event()
    client = Client(make_sender(scope, args.allow_private, args.timeout, MAX_BODY, reuse=True), allows_url=scope.allows_url,
                    max_requests=args.budget, rate=args.rate, headers=args.header, stop=stop)
    if hasattr(args, "fuzz_login"):
        client.logins = LoginGuard(args.login_attempts, args.fuzz_login)
    identities: dict = {}
    for label, (name, value) in args.identity:
        identities.setdefault(label, {})[name] = value
    for name, value in [*args.header, *(h for hs in identities.values() for h in hs.items())]:
        if is_credential(name):              # a page shows one cookie, never the whole header
            for part in _Mask._parts(name, value):
                register_secret(part)
    kw = {}
    kw["raw_send"] = BoundRawSender(scope, args.allow_private, args.timeout, client)
    kw["dns"] = Resolver(servers=args.resolver or None)
    if args.oob_server:
        from .interactsh import InteractshOob
        kw["oob"] = InteractshOob.register(args.oob_server, token=args.oob_token or "")
    return Session(client, scope, allow_risk=tuple(allow) or ("safe", *(RISK_FLAGS[a] for a in args.allow)), identities=identities,
                   allow_private=args.allow_private, log=log, **kw)


def _bind(args, session: Session, urls, hosts=()) -> None:
    """Session headers go to the hosts the operator named, unless told otherwise."""
    if not args.session_all_hosts:
        session.client.bind_credentials(urls, [*hosts, *(r for r in session.scope.include if not r.startswith("*."))])
    if args.login:
        from .login import LoginSession, load_recipe
        session.login = LoginSession(load_recipe(args.login), session.client).attach(session)
    if args.identity_login or args.identity_file:
        from .login import open_identities
        open_identities(session, args.identity_login, args.identity_file, [*urls, *(f"{s}://{h}/" for h in hosts for s in ("https", "http"))])


def _write(path: Path, text: str) -> None:
    text = _UNSAFE.sub(lambda m: f"\\u{ord(m[0]):04x}", text)      # also the JSON escape of the same character
    if str(path) == "-":
        print(text)
    else:
        path.expanduser().write_text(text, encoding="utf-8")


def _own_markdown(data: dict) -> str:
    """A tool that reports something other than findings brings its own text."""
    own = data.get("data")
    return own["markdown"] if isinstance(own, dict) and isinstance(own.get("markdown"), str) else ""


def _emit(args, report: ScanReport, data: dict) -> None:
    from .report import to_markdown, to_sarif
    for path, render in ((args.json, lambda: json.dumps(data, indent=2, ensure_ascii=False, default=str)),
                         (args.md, lambda: _own_markdown(data) or to_markdown(report)),
                         (args.sarif, lambda: json.dumps(to_sarif(report), indent=2, ensure_ascii=False))):
        try:
            if path:
                _write(path, render())
        except OSError as exc:               # the other outputs of a long scan must survive
            print(f"ERROR: {path} was not written: {exc.strerror}", file=sys.stderr)


def _print_findings(findings) -> None:
    for f in findings:
        where = f" [{f.point}:{f.param}]" if f.param else ""
        state = f.detail.get("ledger", {}).get("ledger", "")
        print(f"{f.severity.upper():8} {f.confidence:9} {clean(f.title, 160)}{clean(where, 80)}{f' ({state})' if state else ''}\n"
              f"         {f.method} {clean(f.url, 300)}\n         {clean(f.evidence, 300)}")
        if "source" in f.detail:
            print(f"         source: {clean(source_line(f.detail['source']), 400)}")


def _read_params(module, args) -> dict:
    raw = {}
    for prm in module.PARAMS:
        value = getattr(args, prm.name, None)
        if prm.file and value is not None:
            path = Path(value).expanduser()
            if path.stat().st_size > 200 * 1024 * 1024:
                raise ValueError(f"{path} is larger than 200 MiB")
            value = path.read_bytes() if prm.binary else path.read_text(encoding="utf-8", errors="replace")
        raw[prm.name] = value
    return coerce_params(module, raw)


def _skills(query: str, pack: str) -> int:
    from ..claude import skills
    body = skills.load(query) if query else None
    if body:
        print(body)
        return 0
    rows = skills.search(query, pack, limit=1000 if not query else 25)
    if not query and not pack:
        for name, count in skills.packs().items():
            print(f"{count:4}  {name:16} {skills.schema.PACKS[name]}")
        print(f"{len(rows):4}  in total. Search with: raven-active skills WORDS, or --pack NAME")
        return 0
    for r in rows:
        print(f"{r['name']:42} {r['mode'] or 'core':8} {r['description']}")
    return 0 if rows else 1


def run_parsed(args) -> int:
    """0 = done, 1 = findings of medium or above, 2 = usage error."""
    if args.active_command == "checks":
        rows = [c.info for c in registry.load().values()]
        if args.as_json:
            print(json.dumps([{k: getattr(i, k) for k in ("id", "title", "scope", "severity", "risk", "cwe", "tags",
                                                          "model", "needs_oob")} for i in rows], indent=2))
        else:
            for i in sorted(rows, key=lambda i: i.id):
                print(f"{i.id:34} {i.risk:14} {i.scope:8} {i.title}" + ("  (needs --oob-server)" if i.needs_oob else ""))
        for name, err in registry.errors().items():
            print(f"broken module {name}: {err}", file=sys.stderr)
        return 0

    if args.active_command == "ledger":
        from . import ledger
        try:
            return ledger.show(args.folder, args.dismiss, args.note)
        except (ValueError, OSError) as exc:
            print("ERROR: " + clean(exc), file=sys.stderr)
            return 2

    if args.active_command == "skills":
        return _skills(" ".join(args.query), args.pack)

    if args.active_command == "serve-mcp":
        from ..mcp_server import cli as mcp_server
        try:
            return mcp_server.run(args)
        except (ValueError, OSError) as exc:
            print("ERROR: " + clean(exc, 1000), file=sys.stderr)
            return 2

    def log(text):
        if not args.quiet:
            print(clean(text, 500), file=sys.stderr, flush=True)

    for stream in (sys.stdout, sys.stderr):      # a legacy console must not lose the results to one character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    session = None
    old = None
    try:
        if args.active_command == "auto":
            from ..autopilot import cli as autopilot
            return autopilot.run(args, log)
        module = registry.tools().get(args.active_command)
        offline = getattr(module, "offline", None)
        params = _read_params(module, args) if module else {}
        if args.active_command == "scan" or getattr(module, "NEEDS_TARGET", True) and not (offline and offline(params)):
            session = build_session(args, log)
            if threading.current_thread() is threading.main_thread():
                old = signal.signal(signal.SIGINT, stop_on_signal(session.client.stop))
        if args.active_command == "scan":
            report = _scan(args, session, log)
            from .ledger import quiet_places
            report.findings = _enter(args, report.findings, quiet=quiet_places(report))
            _emit(args, report, report.to_dict())
            if str(args.json) != "-":
                _print_findings(report.findings)
                print(f"{len(report.findings)} findings, {len(report.signals)} passive signals, {report.requests_sent} requests"
                      + (f" (stopped: {clean(report.stopped, 200)})" if report.stopped else ""))
                from .report import lead_lines
                for line in lead_lines(report.signals):
                    print(clean(line, 500))
                if report.coverage:
                    print("coverage: " + clean(report.coverage.line(), 400))
                notes = report.skipped + report.errors
                for note in notes[:10]:
                    print("not tested: " + clean(note, 400))
                if len(notes) > 10:
                    print(f"not tested: {len(notes) - 10} more lines in the --md and --json output")
            found = report.findings
        else:
            from .http import StopScan
            if session:
                _bind(args, session, *named_targets(module, params))
            try:
                result = module.run(session, params)
            except StopScan as exc:
                result = session.stopped_result(exc)
            if session:
                result.lines = [*result.lines, *session.client.notes()]
            told = result.data.get("verdicts") if module.NAME == "verify" and isinstance(result.data, dict) else None
            found = merge_findings(result.findings)
            SourceMap.of(params).mark(found)
            found = result.findings = _enter(args, found, told or ())
            report = ScanReport(findings=found, requests_sent=session.client.sent if session else 0)
            _emit(args, report, result.to_dict())
            if str(args.json) != "-":
                for line in result.lines:
                    print(clean(line, 2000))
                _print_findings(found)
        return 1 if any(f.severity in ("medium", "high", "critical") for f in found) else 0
    except (ValueError, OSError) as exc:
        print("ERROR: " + clean(exc), file=sys.stderr)
        return 2
    finally:
        if old is not None:
            signal.signal(signal.SIGINT, old)
        if session is not None:
            session.oob.close()


def _scan(args, session, log) -> ScanReport:
    from . import coverage
    from .seeds import parse
    if args.retest and not args.coverage:
        raise ValueError("--retest needs --coverage FILE")
    earlier = coverage.load(args.coverage.expanduser()) if args.coverage else None     # a broken file ends it before any request
    seeds, sources = list(args.targets), SourceMap()
    for path in args.imports:
        text = path.expanduser().read_text(encoding="utf-8", errors="replace")
        seeds += parse(text, base_url=args.base_url)
        sources.learn(text, args.base_url or "")
    if not seeds:
        raise ValueError("give at least one URL or --import FILE")
    _bind(args, session, [s if isinstance(s, str) else s.url for s in seeds])
    if session.login:                        # a capture's old cookie must not override the new session
        seeds = [s if isinstance(s, str) else session.login.strip(s) for s in seeds]
    captured = [s for s in seeds if not isinstance(s, str)]
    left_out: list = []
    if args.crawl:
        from .tools.crawl import crawl
        crawled = crawl(session, [s if isinstance(s, str) else s.url for s in seeds])
        seeds += crawled.requests
        left_out = [f"crawl: {note}" for note in crawled.not_read] + ([f"crawl stopped: {crawled.stopped}"] if crawled.stopped else [])
    log(f"{len(seeds)} seed requests")
    dead = _signed_out(session, captured)
    if dead:
        log(dead)
    report = Scanner(session, ScanOptions(
        checks=tuple(args.check), tags=tuple(args.tag), exclude=tuple(args.skip), header_points=args.headers_too,
        passive=not args.no_passive, workers=args.workers, oob_wait=max(0.0, args.oob_wait),
        known=None if args.retest else earlier)).run(seeds)
    report.skipped = left_out + report.skipped
    sources.mark(report.findings)
    if not dead and (dead := _signed_out(session, captured)):
        dead = "at the end of the scan " + dead
    if dead:
        report.skipped.insert(0, dead)
    if earlier and dead:                         # answers to a signed-out session prove nothing for the next run
        report.skipped.insert(1, f"{args.coverage} was not updated, because the session had ended")
    elif earlier:
        try:
            coverage.save(args.coverage.expanduser(), earlier.merge(report.coverage))
        except OSError as exc:                   # the findings of a long scan must survive
            print(f"ERROR: {args.coverage} was not written: {exc.strerror}", file=sys.stderr)
    return report


def _signed_out(session, reqs) -> str:
    from .http import StopScan
    from .session import signed_out
    try:
        return signed_out(session, reqs)
    except StopScan:                         # nothing left to ask with: the scan itself says why
        return ""


def main(argv=None) -> int:
    return run_parsed(parser().parse_args(argv))
