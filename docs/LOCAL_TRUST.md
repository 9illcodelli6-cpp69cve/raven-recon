# Local trust boundaries (H01–H10 hardening)

This page describes what the local RAVEN app now does to protect the machine it
runs on, the user's files and the user's review decisions. It covers the local
controls only. It is the current state of branch `hardening/local-h01-h10`;
earlier documents under `docs/` and `docs/history/` describe earlier states and
are not updated by this change.

Verification levels used below:

- **unit-verified**: covered by tests in `tests/security_local/` (offline, fakes only).
- **not browser-verified**: no real browser or desktop window was driven for this
  change; the UI parts are checked by static tests and by running the page's
  helper functions under Node.

## 1. Host terminal (`/api/v7/terminal/run`) — off by default

- The server refuses to run host commands from the web UI by default. The
  decision is made server-side in `raven/security/host_terminal_policy.py`
  (`decide()`), not by hiding a button.
- Opting in with `RAVEN_HOST_TERMINAL=sandboxed` is not enough on its own:
  execution also needs a sandbox backend, and **none ships**
  (`sandbox_available()` returns `False`). So in practice the terminal never
  executes host commands in this build.
- If the setting cannot be read or the sandbox probe fails, the answer is
  "disabled" (fail closed). There is no fallback to an unsandboxed shell and no
  alternative execution route was added.
- Even when a future sandbox makes it eligible, `/api/v7/terminal/run` also
  needs a trusted local session (section 2).
- `GET /api/v7/terminal/status` now reports `exec_enabled`,
  `exec_disabled_reason` and `trusted_channel`; both UIs (`web/index.html`,
  `web/prototype.html`) show that state and disable the terminal input.
- Impact: typing commands into the in-app terminal no longer runs them. Use a
  normal terminal on the machine instead.
- Unit-verified; not browser-verified.

Not changed (outside this item's scope, still present): other code paths that
can run processes, e.g. the Claude agent's `run_command` tool and the RAVEN-Sec
agents through the shared `ProcessExecutor`. They keep their own gates and the
emergency stop.

## 2. Page token vs trusted session

- The local server still binds to loopback and still checks `Host`, `Origin`
  and the page token (`X-RAVEN-Token`). That token is written into the HTML
  page, so anything that can load the page can read it. It is a CSRF token, not
  a credential.
- Three sensitive operations now also need a **trusted session**
  (`X-RAVEN-Trusted-Session`): running a terminal command, saving the
  Anthropic API key, and selecting a native model checkpoint.
- A trusted session is issued only through the desktop window's pywebview
  bridge (`_WindowApi.trusted_session()` in `launch.py`). It is never served
  over HTTP, never put in the HTML, a URL or an error. It lives only in memory,
  expires after 8 hours, and every session from a previous process is invalid
  after a restart (`raven/security/local_trust.py`).
- **Browser mode** (no desktop window): no trusted channel exists, so those
  three operations are refused with `trusted_session_required`. Set the API key
  through the `ANTHROPIC_API_KEY` environment variable instead.

Real limits (not solved by this change):

- Any process running as the same OS user can read the app's memory, its files
  and its window; the trusted session does not protect against that.
- Any script running inside the desktop page (for example injected through an
  XSS bug) can call the bridge and obtain a session. H08 reduces that risk; it
  does not remove it.
- A normal browser tab that loads the local page can read the page token but
  cannot get a trusted session.

## 3. Model loading

- `raven/security/model_load_guard.py` checks a model path before any loader
  runs: it must be inside the models directory, not a symlink out of it, and in
  an allowed format.
- PyTorch checkpoints are loaded only with `torch.load(..., weights_only=True)`.
  If the installed torch cannot do a restricted load, loading is refused; there
  is no automatic fallback to an unrestricted load.
- Pickle-based artifacts (`.pkl`, `.joblib`, scikit-learn models) are refused
  entirely in `raven/ml/inference.py`; a hash stored next to the file does not
  unlock them.
- Actual model support after this change: native generative checkpoints that
  contain only tensors load as before; checkpoints that need arbitrary objects
  (for example a saved RNG state) are refused and need re-saving as tensors only.
  The legacy scikit-learn `InferenceEngine` path no longer loads its artifacts;
  it is not used by the app's runtime (the app uses `NativeInferenceEngine`).
- Not changed: `raven/sec_ai/train_lora.py` still has a `torch.load` call
  without `weights_only`. It is a training script outside the app's runtime
  paths named in this task.

## 4. Anthropic API key storage

- A new key goes to the OS secret store when the optional `keyring` package
  and a real OS backend are available (macOS Keychain, Windows Credential
  Locker, Secret Service). Plaintext, "null" and `keyrings.alt` backends are
  treated as unavailable.
- Otherwise the key is kept **in memory only** for the running process and is
  not written to disk; the API response says `storage: "memory"` and why.
- `keyring` is not added as a dependency; install it yourself if you want the
  key to survive restarts.
- Old files (`claude/secret.key` + `claude/api_key.enc`) are still read, are not
  deleted and are not migrated automatically.
- Optional, reversible migration (manual):
  1. Install `keyring` and start the desktop app.
  2. Re-enter the key in the UI; it goes to the OS store.
  3. Only after checking it works, move (do not delete) the two old files to a
     backup folder. To roll back, move them back and remove the
     `raven-recon` / `anthropic-api-key` entry from the OS store.
- Tests set `RAVEN_KEYSTORE_NO_OS_STORE=1` (see `tests/conftest.py`) so they
  never touch the real OS store.

## 5. Other controls

- **Task cancel (H05):** `GET`/`HEAD /api/v7/tasks/{id}/cancel` no longer change
  anything (405); cancelling is `POST` with the page token and an allowed
  Origin.
- **Review decisions (H06):** a decision and its audit event are written in one
  SQLite transaction (`Store.apply_review`). On failure nothing is written and
  the API answers 409 `review_not_saved`; a stale or cross-workspace decision is
  a conflict, not an overwrite.
- **Workspaces and human review (H07):** the API ignores an `actor` in the
  request body; a decision sent for another workspace is refused (409
  `workspace_mismatch`); the prototype UI does not send a decision after the
  workspace changed. Automated paths still cannot confirm a finding.
- **Rendering (H08):** user data and error text are escaped before HTML
  insertion in the sinks that were missing it.
- **Redaction (H09):** `raven/security/redaction.py` masks known secrets and
  common credential patterns in API error bodies, request logs and unhandled
  exception output, keeping the useful error code.
- **Stop and restart (H10, already present, now tested):** the emergency stop
  refuses terminal execution; tasks and collection runs left running by a
  previous process are marked interrupted on reopen and are never re-run
  automatically.

## 6. Running the local security tests

```
RAVEN_KEYSTORE_NO_OS_STORE=1 python3 -m pytest -q -p no:cacheprovider tests/security_local
```

No network, API key, model or browser is needed. The H08 helper checks need
`node`; without it those tests are skipped and reported as skipped.
