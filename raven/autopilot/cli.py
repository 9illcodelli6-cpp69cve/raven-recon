"""``raven-active auto``: the hunt in the terminal.

    raven-active auto --scope app.example.com                                   Manual: asks before every step
    raven-active auto --scope app.example.com --policy rules.txt --dry-run      shows the limits and first steps
    raven-active auto --scope app.example.com --policy rules.txt --mode auto --rules-reviewed

``--policy`` is the text of the program's rules page, saved by you. It can only make the run stricter.
"""
from __future__ import annotations

import json
import re
import sys
import time
from dataclasses import replace
from pathlib import Path

from ..analysis import clean
from .guard import AUTO, MANUAL, Audit, Guard
from .hunt import Hunt, Options, Step
from .rules import DEFAULT_MINUTES, MAX_PROFILE_CHARS, Rules, load_profile, with_policy

HELP = "recon, skills, checks and proof in one run: Manual asks before each step, Auto works alone inside your scope"


def add_arguments(p) -> None:
    p.add_argument("targets", nargs="*", metavar="URL", help="where to start (default: the hosts of --scope)")
    g = p.add_argument_group("mode and rules")
    g.add_argument("--mode", choices=(MANUAL, AUTO), default=MANUAL, help="manual (default) asks before each step; auto does not")
    g.add_argument("--policy", type=Path, metavar="FILE", help="text of the program's rules page; can only make the run stricter")
    g.add_argument("--profile", type=Path, metavar="FILE", help="engagement profile (JSON), see docs/AUTOPILOT.md")
    g.add_argument("--rules-reviewed", action="store_true",
                   help="you read the program's rules and they allow automated testing (needed for auto)")
    g.add_argument("--minutes", type=int, help=f"longest run (default {DEFAULT_MINUTES})")
    g.add_argument("--deny-path", action="append", default=[], metavar="PATH", help="/path or host/path to leave alone; repeat for more")
    g.add_argument("--dry-run", action="store_true", help="show the limits and the plan, send nothing")
    g = p.add_argument_group("depth")
    g.add_argument("--import", dest="imports", action="append", type=Path, default=[], metavar="FILE",
                   help="requests to add: HAR, OpenAPI, Postman, Burp XML, curl command or URL list")
    g.add_argument("--max-pages", type=int, default=150)
    g.add_argument("--rounds", type=int, default=3)
    g.add_argument("--no-subdomains", action="store_true", help="do not look for subdomains of wildcard rules")
    g.add_argument("--no-sweep", action="store_true", help="only what skills select, no final pass with every check")
    g.add_argument("--no-browser", action="store_true")
    g.add_argument("--nuclei-dir", default="", metavar="DIR", help="your local copy of nuclei templates")
    g.add_argument("--out", type=Path, metavar="DIR", help="folder for report.md, result.json, capsules.json and audit.jsonl")


_IDENTIFIES = re.compile(r"^user-agent$|bug|bounty|hacker|h1|intigriti|yeswehack|ywh|bugcrowd|research|pentest|scan|test|purpose|contact", re.I)


def rules_from(args) -> Rules:
    from ..active.cli import RISK_FLAGS, _scope
    scope = _scope(args) if args.scope else None
    base = {} if scope is None else {"include": scope.include, "exclude": scope.exclude, "ports": scope.ports}
    if args.profile:
        rules = load_profile(_read(args.profile, MAX_PROFILE_CHARS), **base)
    elif scope is None:
        raise ValueError("--scope or --profile is required: name the hosts the program lets you test")
    else:
        rules = Rules(**{k: tuple(v) for k, v in base.items()})
    change = {"reviewed": rules.reviewed or args.rules_reviewed,
              "allow": tuple(dict.fromkeys((*rules.allow, *(RISK_FLAGS[a] for a in args.allow)))),
              "deny_paths": (*rules.deny_paths, *args.deny_path)}
    change.update({k: v for k, v in (("rate", args.rate), ("max_requests", args.budget), ("max_minutes", args.minutes)) if v is not None})
    policy = _read(args.policy, 2_000_000) if args.policy else ""
    named = {k.lower() for k, _ in rules.headers}
    # Sent to every host in scope, so only what tells the program who you are: any other header is your session's.
    change["headers"] = (*rules.headers, *(h for h in args.header if h[0].lower() not in named and not _secret(h[0])
                                           and (_IDENTIFIES.search(h[0]) or h[0].lower() in policy.lower())))
    rules = replace(rules, **change)
    return with_policy(rules, policy) if args.policy else rules


def _secret(name: str) -> bool:
    from ..active.http import is_credential
    return is_credential(name)


def _read(path: Path, limit: int) -> str:
    path = path.expanduser()
    if path.stat().st_size > limit:
        raise ValueError(f"{path} is too large")
    return path.read_text(encoding="utf-8", errors="replace")


def _show_rules(guard: Guard) -> list:
    r = guard.rules
    return [f"scope      {', '.join(r.include)}" + (f"  without {', '.join(r.exclude[:12])}" if r.exclude else ""),
            f"limits     {r.rate:g} requests/s in total, {r.max_requests} requests, {r.max_minutes} minutes, risk {', '.join(r.allow)}",
            *([f"left alone {', '.join(r.deny_paths[:12])}"] if r.deny_paths else []),
            *([f"closed     {', '.join(r.deny_checks)}"] if r.deny_checks else []),
            *(f"note       {n}" for n in r.notes[:8])]


def asker(guard: Guard, stream=None, read=input):
    """Manual in a terminal. Without a terminal every answer is no."""
    always = {"no": False}

    def ask(step: Step) -> str:
        if always["no"]:
            return "stop"
        print(f"\n[{step.id}] {clean(step.title, 300)}", file=sys.stderr)
        for line in filter(None, (clean(step.why, 300), f"up to {step.requests} requests, risk {step.risk}" if step.requests else "",
                                  *(f"  {clean(u, 200)}" for u in step.urls[:5]),
                                  f"  ... and {len(step.urls) - 5} more" if len(step.urls) > 5 else "")):
            print(f"     {line}", file=sys.stderr)
        for _ in range(20):
            try:
                print("     run it? [y]es  [n]o  [a]uto from here  [q]uit: ", end="", file=sys.stderr, flush=True)
                answer = read().strip().lower()
            except EOFError:
                always["no"] = True
                print("\nno answer: stopping", file=sys.stderr)
                return "stop"
            if answer in ("y", "yes"):
                return "yes"
            if answer in ("n", "no"):
                return "no"
            if answer in ("q", "quit"):
                return "stop"
            if answer in ("a", "auto"):
                try:
                    guard.auto()
                    return "yes"                     # the hunt then asks Auto's own limits about this step too
                except ValueError as exc:
                    print(f"     {clean(exc, 1000)}", file=sys.stderr)
        always["no"] = True
        return "stop"
    return ask


def run(args, log) -> int:
    """0 = done, 1 = a finding of medium or above was proven again, 2 = usage error (raised as ValueError).
    An interrupted or stopped run still writes its report and ends with 0 or 1; the report says why it stopped."""
    import signal
    import threading
    from ..active.cli import _bind, _write, build_session
    from ..active.seeds import parse
    from .report import summary_lines, to_markdown
    if args.sarif:
        raise ValueError("auto writes no SARIF: use --json, --md or --out")
    rules = rules_from(args)
    out = args.out.expanduser() if args.out else None
    if out:
        out.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    guard = Guard(rules, audit=Audit(out / f"audit-{stamp}.jsonl" if out else None))
    targets = [t if "://" in t else f"https://{t}/" for t in args.targets]
    for url in targets:
        why = guard.refuses(url)
        if why:
            raise ValueError(f"{url[:200]}: {why}")
    args.scope, args.exclude = list(rules.include), list(rules.exclude)
    args.rate, args.budget = rules.rate, rules.max_requests
    args.header = [*args.header, *(h for h in rules.headers if h not in args.header)]
    for line in _show_rules(guard):
        print(clean(line, 600), file=sys.stderr)
    if args.mode == AUTO and not args.dry_run:
        guard.auto()
    for b in rules.auto_blockers() if args.mode == MANUAL or args.dry_run else ():
        print("auto needs  " + clean(b, 400), file=sys.stderr)
    if args.dry_run:                                 # neither registers a callback name nor logs in
        args.oob_server = args.login = None
        args.identity_login = []
    session = build_session(args, log, scope=guard.scope, allow=rules.allow)
    old = None
    try:
        if threading.current_thread() is threading.main_thread():
            old = signal.signal(signal.SIGINT, lambda *_: session.client.stop.set())
        seeds = []
        for path in args.imports:
            seeds += parse(path.expanduser().read_text(encoding="utf-8", errors="replace"))
        ask = asker(guard, read=_interruptible(session.client.stop))
        for label, path in [("", args.login), *args.identity_login] if args.mode == MANUAL else ():
            if not path:
                continue
            from ..active.login import load_recipe
            steps = load_recipe(path).steps
            answer = ask(Step("login", "Log in with your recipe" + (f" for account {label!r}" if label else ""),
                              "Sends your own test account's password to these addresses.",
                              tuple(s.url for s in steps), requests=len(steps) + 3))
            if answer == "stop":
                print("stopped before anything was sent")
                return 0
            if answer != "yes":
                args.login = args.login if label else None
                args.identity_login = [x for x in args.identity_login if x != (label, path)]
        session.client.always = rules.headers
        session.client.gate, session.client.total_rate = guard.before, True      # a login counts and waits like any request
        if args.login:
            guard.audit.write("login", recipe=str(args.login))
        for label, path in args.identity_login:
            guard.audit.write("login", account=label, recipe=str(path))
        _bind(args, session, targets + [s.url for s in seeds])
        if session.login:
            seeds = [session.login.strip(s) for s in seeds]
        options = Options(max_pages=max(1, args.max_pages), max_rounds=max(1, args.rounds), subdomains=not args.no_subdomains,
                          sweep=not args.no_sweep, browser=not args.no_browser, nuclei_dir=args.nuclei_dir, dry_run=args.dry_run)
        result = Hunt(session, guard, ask, options).run(targets, seeds).to_dict()
    finally:
        if old is not None:
            signal.signal(signal.SIGINT, old)
        session.oob.close()
    state = guard.snapshot()
    report = to_markdown(result, state)
    data = {**result, "guard": state}
    text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    files = [(out / "report.md", report), (out / "result.json", text),
             (out / "capsules.json", json.dumps(result["capsules"], indent=2, ensure_ascii=False))] if out else []
    for path, content in [*files, *((p, c) for p, c in ((args.json, text), (args.md, report)) if p)]:
        try:
            _write(path, content)
        except OSError as exc:                       # the other outputs of a long run must survive
            print(f"ERROR: {path} was not written: {exc.strerror}", file=sys.stderr)
    proven = [f for f in result["findings"] if f["proof"]["verdict"] == "reproduced"]
    code = 1 if any(f["severity"] in ("medium", "high", "critical") for f in proven) else 0
    if guard.audit.failed:
        print("WARNING: the audit log is incomplete: " + clean(guard.audit.failed, 200), file=sys.stderr)
    if "-" in (str(args.json), str(args.md)):        # standard output is that document, nothing else
        return code
    if args.dry_run:
        for s in result["steps"]:
            print(clean(f"{s['id']:5} {s['title']}  ({s['note']})", 400))
        print("dry run: nothing was sent" + (f" ({result['stopped']})" if result["stopped"] else ""))
        return 0
    for f in result["findings"]:
        print(clean(f"{f['severity'].upper():8} {f['proof']['verdict']:15} {f['title']}  {f['method']} {f['url']}"
                    + (f" [{f['point']}:{f['param']}]" if f.get("param") else ""), 500))
    for c in result["chains"][:10]:
        print(clean(f"CHAIN    {c['severity_before']} to {c['severity_after']}: {c['title']}", 400))
    print(clean(f"{len(result['findings'])} findings, {len(proven)} proven again, {len(result['chains'])} chains, "
                f"{len(state['paused'])} paused hosts, {len(result['held'])} held for you, {result['requests_sent']} requests"
                + (f" (stopped: {result['stopped']})" if result["stopped"] else ""), 500))
    for line in summary_lines(result):
        print(clean(line, 500))
    if out:
        print(f"written to {out}")
    return code


def _interruptible(stop):
    """``input()`` during which Ctrl-C ends the run (elsewhere the handler only sets ``stop``)."""
    import signal
    import threading

    def read() -> str:
        main = threading.current_thread() is threading.main_thread()
        old = signal.signal(signal.SIGINT, signal.default_int_handler) if main else None
        try:
            return input()
        except KeyboardInterrupt:
            stop.set()
            raise EOFError from None
        finally:
            if main:
                signal.signal(signal.SIGINT, old)
    return read
