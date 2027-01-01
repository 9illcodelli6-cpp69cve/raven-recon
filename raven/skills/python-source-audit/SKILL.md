---
name: python-source-audit
description: Load when the code base is Python, whether a web service, worker, CLI or library. Names the Python calls and framework defaults that fail in practice, with the questions that separate real from harmless.
pack: code-report
mode: offline
when: file:python
cwe: CWE-94, CWE-502, CWE-22, CWE-78
tools: routes, code, patchdiff
---
# Python Source Audit

## Purpose
Work through the Python-specific ways in which data becomes code, paths or queries, and through the framework switches that turn protections off.

## Boundaries
- Use `python3 -I` for every harness and keep it outside the audited tree: a repo may contain `json.py` or a `sitecustomize.py` that would be imported. Never run `setup.py`, `conftest.py` or notebooks.
- Unpickle only data you built yourself.

## Workflow
1. Identify the frame: Django, Flask, FastAPI, Starlette, aiohttp, Celery, plain library. Read settings modules for `DEBUG`, `ALLOWED_HOSTS`, `SECRET_KEY` origin, and the serializer used for sessions and tasks.
   The operator's `raven-active routes ./src` reads Flask, FastAPI, Django, REST framework, aiohttp, Tornado and Odoo routes with their decorators and dependencies. `raven-active code --path ./src` then follows request data to the calls of points 2 to 6; its output says whether each call on the way was resolved exactly or only by name. Values stored and read again later, and Jinja templates, are not followed.
2. Data to code:
   - `eval`, `exec`, `compile`, `numexpr`, pandas `query()` and `DataFrame.eval`, `__import__`, `importlib.import_module(name)`
   - `pickle`, `dill`, `joblib`, `shelve`, `torch.load` with full unpickling, `yaml.load` using `Loader`/`UnsafeLoader`; `marshal`
   - `jinja2.Template(text)`, `env.from_string`, `render_template_string`; plain `"...".format(obj)` with a user format string walks attributes (`{0.__class__}`)
3. Processes: `shell=True`, `os.system`, `os.popen`; with list arguments still look for option injection into `git`, `tar`, `ffmpeg`, `curl`.
4. Files:
   - `os.path.join(base, x)` and `Path(base) / x` discard `base` if `x` is absolute
   - a `startswith(base)` check without a trailing separator
   - `tarfile.extractall`: see whether a `filter` is passed and which Python runs, because the `data` filter became the default only in 3.14
   - `tempfile.mktemp`; `send_file` given a raw path (`send_from_directory` is the guarded one)
5. Queries: f-strings and `%` inside `execute`, Django `.raw`, `.extra`, `RawSQL`; SQLAlchemy `text()`; and `filter(**request.GET.dict())`, which lets a client traverse relations such as `user__password__startswith`.
6. Requests: `requests` follows redirects by default, so a host check before the call covers only the first hop. `urlparse` and the HTTP library may disagree on odd URLs.
7. Small things with large effect:
   - `assert` used for permission checks disappears with `-O`
   - mutable default arguments and module globals share data between requests
   - `re.match` anchors only the start, and `$` also matches before a final newline; `fullmatch` is strict
   - `random` instead of `secrets` for tokens; `==` instead of `hmac.compare_digest`
   - XML: `lxml` with entity resolution, older `xml.sax`
8. Framework defaults: FastAPI dependencies declared on a router but missing on one later added with `app.get`; DRF views without `permission_classes` fall back to the global default; Django `@csrf_exempt` with cookie sessions; Celery accepting `pickle` content.

## Evidence to keep
- Python and package versions, settings lines, and who can submit the input.
- Harness with one benign and one crafted input, and both results.

## When to stop
- Every hit in points 2 to 5 is classified by origin of its argument and the permission defaults are confirmed.
- If the only writer of a pickle is the service itself, check the store's exposure, then close it.

## Common mistakes
- Flagging `subprocess.run([...])` without showing argument control.
- Forgetting management commands and admin actions that process uploaded files.
- Overlooking type coercion by pydantic, which may turn a string into the value you thought was refused.
