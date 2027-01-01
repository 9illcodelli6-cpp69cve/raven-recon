"""``raven-active auto``: the hunt in the terminal.

    raven-active auto --scope app.example.com                                   Manual: asks before every step
    raven-active auto --scope app.example.com --policy rules.txt --dry-run      shows the limits and first steps
    raven-active auto --scope app.example.com --policy rules.txt --mode auto --rules-reviewed

    raven-active auto --scope app.example.com --out acme ...                     keeps the hunt in acme/resume while it runs
    raven-active auto --resume acme                                              goes on after a kill, a stop or a pause
    raven-active auto --tighten acme --deny-path /billing --rate 1               another terminal: stricter limits, at once

``--policy`` is the text of the program's rules page, saved by you. It can only make the run stricter. A resumed hunt
starts in Manual unless ``--mode auto --rules-reviewed`` is given again, keeps its used-up requests and time, and is
refused when a limit you give is looser than before. Sessions are never saved: give ``-H``, ``--identity`` and
``--login`` again.
"""
from __future__ import annotations

import json
import re
import sys
import time
from contextlib import nullcontext
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

from ..analysis import clean
from . import nextsteps
from .alone import take
from .guard import AUTO, MANUAL, Audit, Guard
from .hunt import Hunt, Options, Step
from .rules import DEFAULT_MINUTES, GRAPHQL, MAX_PROFILE_CHARS, Rules, both, load_profile, looser, with_policy

FOLDER = "resume"                                   # below --out, readable by the owner only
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
    g = p.add_argument_group("go on, or change a running hunt")
    g.add_argument("--resume", type=Path, metavar="DIR", help="go on with the hunt in this --out folder; give your sessions again")
    g.add_argument("--lift-pause", action="append", default=[], metavar="HOST", help="with --resume: try a host again that had kept refusing")
    g.add_argument("--tighten", type=Path, metavar="DIR",
                   help="hand stricter limits (--rate, --budget, --minutes, --exclude, --deny-path) to the hunt in this folder, and nothing else")
    g = p.add_argument_group("over several runs")
    g.add_argument("--coverage", type=Path, metavar="FILE", help="tests that were clean in an earlier hunt or scan are not sent again; "
                   "the file is updated at the end. One file per account")
    g.add_argument("--ledger", type=Path, metavar="DIR", help="keep the findings of all runs in this folder and say which are new, seen before or back")
    g = p.add_argument_group("messages to you (off by default)")
    g.add_argument("--notify", action="store_true", help="desktop notification when a step waits, Auto pauses or the hunt is over")
    g.add_argument("--notify-webhook", metavar="FILE", help="the same as an https POST: a file (chmod 600) with the address, or the address")
    g.add_argument("--notify-hosts", action="store_true", help="name the hosts of the scope in these messages (default: states and counts only)")
    g = p.add_argument_group("depth")
    g.add_argument("--import", dest="imports", action="append", type=Path, default=[], metavar="FILE",
                   help="requests to add: HAR, OpenAPI, Postman, Burp XML, curl command or URL list")
    g.add_argument("--app", action="append", type=Path, default=[], metavar="FILE",
                   help="APK, AAB or IPA of the program: its GET addresses inside your scope are added. Read offline, adds no host")
    g.add_argument("--max-pages", type=int, default=150)
    g.add_argument("--rounds", type=int, default=3)
    g.add_argument("--no-subdomains", action="store_true", help="do not look for subdomains of wildcard rules")
    g.add_argument("--no-sweep", action="store_true", help="only what skills select, no final pass with every check")
    g.add_argument("--no-browser", action="store_true")
    g.add_argument("--nuclei-dir", default="", metavar="DIR", help="your local copy of nuclei templates")
    g.add_argument("--out", type=Path, metavar="DIR", help="folder for report.md, result.json, capsules.json and audit.jsonl; "
                   "with it a hunt survives a crash and can be resumed")


_IDENTIFIES = re.compile(r"^user-agent$|bug|bounty|hacker|h1|intigriti|yeswehack|ywh|bugcrowd|research|pentest|scan|test|purpose|contact", re.I)


def rules_from(args) -> Rules:
    from ..active.cli import _scope
    scope = _scope(args) if args.scope else None
    base = {} if scope is None else {"include": scope.include, "exclude": scope.exclude, "ports": scope.ports}
    if args.profile:
        rules = load_profile(_read(args.profile, MAX_PROFILE_CHARS), **base)
    elif scope is None:
        raise ValueError("--scope or --profile is required: name the hosts the program lets you test")
    else:
        rules = Rules(**{k: tuple(v) for k, v in base.items()})
    return _with_flags(rules, args)


def _with_flags(rules: Rules, args) -> Rules:
    from ..active.cli import RISK_FLAGS
    change = {"reviewed": rules.reviewed or args.rules_reviewed,
              "allow": tuple(dict.fromkeys((*rules.allow, *({**RISK_FLAGS, "graphql-read": GRAPHQL}[a] for a in args.allow)))),
              "deny_paths": (*rules.deny_paths, *args.deny_path)}
    change.update({k: v for k, v in (("rate", args.rate), ("max_requests", args.budget), ("max_minutes", args.minutes)) if v is not None})
    policy = _read(args.policy, 2_000_000) if args.policy else ""
    named = {k.lower() for k, _ in rules.headers}
    # Sent to every host in scope, so only what tells the program who you are: any other header is your session's.
    change["headers"] = (*rules.headers, *(h for h in args.header if h[0].lower() not in named and not _secret(h[0])
                                           and (_IDENTIFIES.search(h[0]) or h[0].lower() in policy.lower())))
    rules = replace(rules, **change)
    return with_policy(rules, policy) if args.policy else rules


def resumed_rules(saved: Rules, args) -> Rules:
    """The saved rules made stricter by the command line. Raises ``ValueError`` when it asks for anything looser.
    That the rules were reviewed has to be said again."""
    saved = replace(saved, reviewed=False)
    if args.scope or args.profile:
        new = rules_from(args)
        named = {"include", "ports"} if args.scope else set()
        named |= set(json.loads(_read(args.profile, MAX_PROFILE_CHARS))) & set(asdict(new)) if args.profile else set()
    else:
        new, named = _with_flags(replace(saved, exclude=(*saved.exclude, *args.exclude)), args), set()
    named |= {k for k, v in (("rate", args.rate), ("max_requests", args.budget), ("max_minutes", args.minutes), ("allow", args.allow)) if v}
    wider = looser(saved, replace(saved, **{k: getattr(new, k) for k in named & {
        "include", "ports", "rate", "max_requests", "max_minutes", "allow", "window", "respect_robots"}}))
    if wider:
        raise ValueError("a resumed hunt keeps to its limits or stricter ones: " + "; ".join(wider))
    return both(saved, new)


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


def asker(guard: Guard, notifier=None, read=input):
    """Manual in a terminal. Without one nobody answers ("later"), and nothing is sent."""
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
                with notifier.waiting() if notifier else nullcontext():
                    answer = read().strip().lower()
            except EOFError:
                always["no"] = True
                print("\nno answer: stopping", file=sys.stderr)
                return "later"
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


def _tighten(args) -> int:
    from .saved import hand_over
    change = {k: v for k, v in (("rate", args.rate), ("max_requests", args.budget), ("max_minutes", args.minutes), ("exclude", args.exclude),
                                ("deny_paths", args.deny_path)) if v}
    if not change:
        raise ValueError("--tighten needs --rate, --budget, --minutes, --exclude or --deny-path")
    if hand_over(args.tighten.expanduser() / FOLDER, change):
        print("handed over: the hunt takes it before its next request and says so in its output")
    else:
        print("no hunt is running there: it counts when you resume that one")
    return 0


def _accounts(args) -> dict:
    """Which sessions a run has, by name only."""
    return {"headers": sorted({k.lower() for k, _ in args.header if _secret(k)}), "login": bool(args.login),
            "identities": sorted({label for label, _ in [*args.identity, *args.identity_login, *args.identity_file]})}


def _imported(args, guard: Guard, old: dict, notes: list) -> list:
    """Requests of the files. A resumed hunt reads the files it began with again: their sessions were not saved."""
    from ..active.seeds import parse
    from .saved import digest
    paths, seeds = list(args.imports), []
    for path, was in old.get("imports", ()) if not paths else ():
        try:
            same = digest(Path(path)) == was
        except OSError:
            same = False
        paths += [Path(path)] if same else []
        notes += [] if same else [f"{path} is gone or was changed: it was not read again. What needs its sessions is left out"]
    for path in paths:
        seeds += parse(path.expanduser().read_text(encoding="utf-8", errors="replace"))
    for path in args.app:
        from ..active.tools.mobile import app_requests
        found = app_requests(path.expanduser().read_bytes(), guard.scope)
        print(f"{clean(path.name, 100)}: {len(found)} GET addresses inside the scope", file=sys.stderr)
        notes += [] if found else [f"{path.name}: names no GET address inside the scope"]
        seeds += found
    return seeds


def run(args, log) -> int:
    """0 = done, 1 = a finding of medium or above was proven again, 2 = usage error (raised as ValueError).
    An interrupted or stopped run still writes its report and ends with 0 or 1; the report says why it stopped."""
    from .saved import Saved
    if args.tighten:
        return _tighten(args)
    if not args.resume:
        if args.lift_pause:
            raise ValueError("--lift-pause needs --resume")
        made: list = []
        try:
            return _run(args, log, None, made)
        finally:
            for held in made:
                held.release()
    if args.dry_run or args.targets or args.app or args.out and args.out.expanduser() != args.resume.expanduser():
        raise ValueError("--resume goes on with the hunt as it was: no URL, --app, --dry-run or other --out")
    args.out = args.resume
    saved = Saved.open(args.resume.expanduser() / FOLDER)
    was, made = saved.header.get("state"), []
    try:
        return _run(args, log, saved, made)
    except BaseException:
        if saved.header.get("state") == "running" != was:        # refused, or broken, before the hunt went on
            saved.close(was, saved.header.get("why", ""))
        raise
    finally:
        for held in (saved, *made):
            held.release()


def _run(args, log, saved, made: list) -> int:
    """``made`` gets the folder that is set up for a new hunt, and the locks of its sites: the caller gives them back."""
    import signal
    import threading
    from .. import notify
    from ..active import coverage
    from ..active.cli import _bind, _enter, _write, build_session
    from ..active.http import stop_on_signal
    from .report import summary_lines, to_markdown
    from .saved import Saved
    if args.sarif:
        raise ValueError("auto writes no SARIF: use --json, --md or --out")
    old_run = saved.header if saved else {}
    loose = {k for k in ("allow_private", "session_all_hosts") if getattr(args, k)}
    if saved:
        rules = resumed_rules(saved.rules(), args)
        if loose - set(old_run.get("loose", ())):
            raise ValueError("a resumed hunt keeps to its limits or stricter ones: it ran without "
                             + ", ".join("--" + k.replace("_", "-") for k in sorted(loose - set(old_run.get("loose", ())))))
        saved.same_accounts(_accounts(args))
        for name in ("coverage", "ledger"):
            if not getattr(args, name) and old_run.get("files", {}).get(name):
                setattr(args, name, Path(old_run["files"][name]))
    else:
        rules = rules_from(args)
    out = args.out.expanduser() if args.out else None
    earlier = coverage.load(args.coverage.expanduser()) if args.coverage else None     # a broken file ends it before any request
    notifier = notify.Notifier(args.notify, args.notify_webhook or "", rules.include if args.notify_hosts else (), log=log).not_into(replace(rules, exclude=()).scope.allows_host)
    if saved:
        guard = Guard(rules, audit=saved.audit())
    else:
        if out:
            if not args.dry_run:
                Saved.vacant(out / FOLDER)
            out.mkdir(parents=True, exist_ok=True)
        guard = Guard(rules, audit=Audit(out / f"audit-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.jsonl" if out else None))
    if not args.dry_run:
        locks, guard.crowded = take(rules)
        made += locks
    targets = list(old_run.get("targets", ())) or [t if "://" in t else f"https://{t}/" for t in args.targets]
    for url in targets if not saved else ():
        why = guard.refuses(url)
        if why:
            raise ValueError(f"{url[:200]}: {why}")
    args.scope, args.exclude = list(rules.include), list(rules.exclude)
    args.rate, args.budget = rules.rate, rules.max_requests
    args.header = [*args.header, *(h for h in rules.headers if h not in args.header)]
    notes: list = []
    seeds = _imported(args, guard, old_run, notes)
    options = Options(**old_run["options"]) if saved else Options(
        max_pages=max(1, args.max_pages), max_rounds=max(1, args.rounds), subdomains=not args.no_subdomains,
        sweep=not args.no_sweep, browser=not args.no_browser, nuclei_dir=args.nuclei_dir, dry_run=args.dry_run)
    if saved:
        saved.take_up(guard)
        for host in args.lift_pause:
            if not guard.paused(host):
                raise ValueError(f"{host[:200]} is not paused")
            guard.resume_host(host)
    for line in _show_rules(guard):
        print(clean(line, 600), file=sys.stderr)
    if saved:
        print(f"resumed    {guard.requests} of {rules.max_requests} requests and {guard.auto_seconds / 60:.0f} minutes of Auto are used up", file=sys.stderr)
    if args.mode == AUTO and not args.dry_run:
        guard.auto()
    for b in rules.auto_blockers() if args.mode == MANUAL or args.dry_run else ():
        print("auto needs  " + clean(b, 400), file=sys.stderr)
    if args.dry_run:                                 # neither registers a callback name nor logs in
        args.oob_server = args.login = None
        args.identity_login = []
    if out and not args.dry_run and not saved:
        saved = Saved.new(out / FOLDER, guard, options=asdict(options), targets=targets, accounts=_accounts(args), imports=args.imports, loose=loose,
                          files={k: str(v.expanduser().resolve()) for k in ("coverage", "ledger") if (v := getattr(args, k))})
        made.append(saved)
    session = old = None
    try:
        session = build_session(args, log, scope=guard.scope, allow=rules.allow)
        if threading.current_thread() is threading.main_thread():
            old = signal.signal(signal.SIGINT, stop_on_signal(session.client.stop))
        ask = asker(guard, notifier, read=_interruptible(session.client.stop))
        for label, path in [("", args.login), *args.identity_login] if args.mode == MANUAL else ():
            if not path:
                continue
            from ..active.login import load_recipe
            steps = load_recipe(path).steps
            answer = ask(Step("login", "Log in with your recipe" + (f" for account {label!r}" if label else ""),
                              "Sends your own test account's password to these addresses.",
                              tuple(s.url for s in steps), requests=len(steps) + 3))
            if answer in ("stop", "later"):
                print("stopped before anything was sent")
                if saved:
                    saved.close("stopped", "not signed in")
                return 0
            if answer != "yes":
                args.login = args.login if label else None
                args.identity_login = [x for x in args.identity_login if x != (label, path)]
        session.client.always = rules.headers
        session.client.keep_home(rules.headers)
        session.client.journal = guard.journal
        session.client.gate, session.client.total_rate = guard.before, True      # a login counts and waits like any request
        if args.login:
            guard.audit.write("login", recipe=str(args.login))
        for label, path in args.identity_login:
            guard.audit.write("login", account=label, recipe=str(path))
        _bind(args, session, targets + [s.url for s in seeds])
        if session.login:
            seeds = [session.login.strip(s) for s in seeds]
        guard.told = lambda kind: notifier.tell(kind, held=len(guard.held), requests=guard.requests)
        hunt = Hunt(session, guard, ask, options, saved=saved, known=earlier)
        hunt.result.not_tested += notes
        result = hunt.run(targets, seeds).to_dict()
    finally:
        if old is not None:
            signal.signal(signal.SIGINT, old)
        if session is not None:
            session.oob.close()
    _across_runs(args, result, hunt, earlier, _enter)
    if out and not args.dry_run:
        nextsteps.place(result["next_steps"], out)
    state = guard.snapshot()
    report = to_markdown(result, state)
    data = {**result, "guard": state}
    text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    files = [(out / "report.md", report), (out / "result.json", text),
             (out / "capsules.json", json.dumps(result["capsules"], indent=2, ensure_ascii=False)),
             *((out / s["file"], s["request"]) for s in result["next_steps"] if s.get("file"))] if out else []
    if out and any(s.get("file") for s in result["next_steps"]):
        (out / nextsteps.FOLDER).mkdir(mode=0o700, exist_ok=True)
    for path, content in [*files, *((p, c) for p, c in ((args.json, text), (args.md, report)) if p)]:
        try:
            _write(path, content)
            if (path, content) in files:
                path.chmod(0o600)                    # evidence of a target's flaws
        except OSError as exc:                       # the other outputs of a long run must survive
            print(f"ERROR: {path} was not written: {exc.strerror}", file=sys.stderr)
    if saved:
        saved.end(result)                            # only now: a kill before this line loses nothing
    proven = [f for f in result["findings"] if f["proof"]["verdict"] == "reproduced"]
    guard.told = lambda kind: None
    notifier.tell("unanswered" if result["paused"] else "stopped" if result["stopped"] else "ended", findings=len(result["findings"]), proven=len(proven),
                  held=len(result["held"]), requests=result["requests_sent"])
    notifier.close()
    code = 1 if any(f["severity"] in ("medium", "high", "critical") for f in proven) else 0
    if guard.audit.failed:
        print("WARNING: the audit log is incomplete: " + clean(guard.audit.failed, 200), file=sys.stderr)
    if result["stopped"] and saved:
        print(f"to go on: raven-active auto --resume {out}" if guard.requests < rules.max_requests else
              "its request budget is used up: what was not reached is in the report", file=sys.stderr)
    elif not out and not args.dry_run:
        print("nothing of this hunt was kept for --resume: that needs --out DIR", file=sys.stderr)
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
    for s in result["next_steps"][:3]:
        print(clean(f"NEXT     {s['title']}: {'; '.join(s['could_show'][:1] or s.get('by_hand', [])[:1])}", 300))
    if len(result["next_steps"]) > 3:
        print(f"         and {len(result['next_steps']) - 3} more held for you, with the commands in the report")
    if out:
        print(f"written to {out}")
    return code


def _across_runs(args, result: dict, hunt: Hunt, earlier, enter) -> None:
    """Into the coverage file and the ledger of findings."""
    from ..active import coverage
    from ..active.ledger import quiet_places
    table = hunt.coverage
    if hunt.signed_out:
        result["not_tested"].insert(0, clean(f"at the end of the hunt {hunt.signed_out}", 500))
    if earlier is not None and hunt.signed_out:      # answers to a signed-out session prove nothing for the next run
        result["not_tested"].insert(1, f"{args.coverage} was not updated, because the session had ended")
    elif earlier is not None and table is not None:
        try:
            coverage.save(args.coverage.expanduser(), earlier.merge(table))
        except OSError as exc:
            print(f"ERROR: {args.coverage} was not written: {exc.strerror}", file=sys.stderr)
    if not args.ledger:
        return
    gone = {"not_reproduced"}
    rows = [SimpleNamespace(detail=f["detail"], to_dict=lambda f=f: f, row=f) for f in result["findings"] if f["proof"]["verdict"] not in gone]
    said = [{**f, "verdict": f["proof"]["verdict"], "reason": f["proof"]["reason"]} for f in result["findings"] if f["proof"]["verdict"] in gone]
    shown = [x.row for x in enter(args, rows, said, quiet_places(SimpleNamespace(coverage=table)) if not hunt.signed_out else ())]
    dismissed = len(rows) - len(shown)
    result["findings"] = [f for f in result["findings"] if f["proof"]["verdict"] in gone or any(f is s for s in shown)]
    if dismissed:
        result["not_tested"].append(f"{dismissed} finding(s) that you dismissed earlier are not shown")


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
