---
name: flask-and-werkzeug
description: Load for Flask or Werkzeug applications. Covers readable signed session cookies, secret strength on your own cookie, the debug console, template string rendering and blueprint hooks.
pack: stack
mode: auto
when: tech:flask, tech:werkzeug, tech:werkzeug-debugger
cwe: CWE-1336, CWE-489, CWE-522, CWE-862
checks: ssti.eval, exposure.files, lfi.read, redirect.open
ops: analyzers.ssti_markers, analyzers.cookies, reqlab.encoders_smart_decode
---
# Flask and Werkzeug

## Purpose
Flask ships little and trusts one secret. Look at what the client-side session says, whether that secret is a tutorial value, and whether user text is rendered as a template.

## Boundaries
- The Werkzeug console is code execution. Its presence is the proof: do not submit a PIN, do not compute one from leaked machine ids, do not run an expression in it.
- Check a secret only against your own cookie and offline. If it matches, do not forge another user's session; the matching signature is conclusive.
- Template probes stop at arithmetic or at the engine name.

## Workflow
1. Identify: `Server: Werkzeug/x Python/y` (the development server itself, worth noting), or a `session` cookie that starts with `eyJ`, or with `.eJ` when compressed.
2. Run `active_scan` with the listed checks, `ssti.eval` on everything that reflects, including path segments and 404 pages. Old tutorials build the error page with `render_template_string` and the requested address.
3. Decode your own cookie in `run_command`. It has three parts separated by dots: data, timestamp, signature. URL-safe base64, plus zlib if there is a leading dot.

| Found in the session | Follow-up |
|---|---|
| `user_id`, `_user_id`, `role`, `is_admin` | authority rests on the secret |
| `oauth_token`, `otp`, `captcha`, reset codes | the client can read a value that should stay on the server |
| `_flashes`, `csrf_token` only | normal |
| a bare random id | server-side sessions, nothing to read |

4. Secret test, offline: default signing is HMAC-SHA1 with a key derived from the secret and the salt `cookie-session`. Try the short list of values printed in documentation (`dev`, `secret`, `changeme`, `super secret key`, `your-secret-key`), and anything found in the target's own public code. No large word list.
5. A wrong type in a form or JSON field may open the interactive traceback. Look for `EVALEX` in the page and for code context with paths. `exposure.files` looks at `/console`.
6. Coverage of login checks: `@blueprint.before_request` covers that blueprint only. Compare routes with the same prefix served by different blueprints, and Flask-Admin under `/admin/`, where each view needs its own `is_accessible`.
7. Decorator order: with `@login_required` above `@app.route` the unprotected function is registered. In source this is visible in one search; from outside it is one open route among closed siblings.
8. Downloads: `send_file(user_value)` has no base directory, `send_from_directory` has. Point `lfi.read` at download and avatar routes.
9. Below 2.2.5 and 2.3.2 a caching proxy could store a refreshed permanent session cookie (CVE-2023-30861), so check `Vary: Cookie`.

## Evidence to keep
- Decoded session keys with values masked, and the name of the matching secret's source, not the secret itself.
- Console or traceback: title, `EVALEX` line, version.
- Template: two products from two random pairs, in different requests.

## When to stop
An evaluated expression, an exposed console or a matching secret is critical. Report the same day and stop testing that host until it is fixed.

## Common mistakes
- Calling the readable session a vulnerability when it holds only a user id.
- Confusing a JWT with a Flask cookie: both start with `eyJ`, the JWT's first part contains `alg`.
- Reporting Jinja2 output that the browser computed, not the server.
