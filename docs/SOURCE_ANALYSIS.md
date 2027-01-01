# Source analysis: `code`, `routes`, `patchdiff`

For source you are allowed to audit: an open-source target, a plugin, code the program gave you. All three work offline. They send no request, and
nothing in the folder is imported, built or run; symbolic links out of it are not followed.

What they print are **leads to read, not vulnerabilities**, and a place that is not listed is not safe because of that.

```bash
raven-active routes ./app                                        # 1. what can be reached, and by whom
raven-active code --path ./app --json flows.json                 # 2. outside data that reaches dangerous calls
raven-active patchdiff ./app --old v1.4.2 --new v1.4.3           # 3. what a release repaired, and where the same code still stands
```

- [`code`](#code)
- [`routes`](#routes)
- [`patchdiff`](#patchdiff)
- Solidity has its own tool: `raven-active contract --path ./src`.

## `code`

Follows outside data (request parameters, bodies, headers, uploads, browser addresses, socket messages) through Python, PHP, JavaScript and TypeScript to
dangerous calls.

```bash
raven-active code --path ./plugin
raven-active code --path ./app --classes sql,cmd,ssrf --json out.json --sarif out.sarif
raven-active code --path ./app --only controllers/ --weak
raven-active code --path ./monorepo --seconds 1200
```

| Option | Meaning |
|---|---|
| `--path` | folder or file to read (required) |
| `--classes` | `sql nosql cmd code deser include template upload path ssrf xss archive xml redirect`, comma-separated |
| `--only` | only candidates whose file or route contains one of these texts |
| `--weak` | also list paths through library calls whose effect is not known |
| `--everything` | also read tests and fixtures |
| `--seconds` | time limit, default 300; what was not reached is listed |

**What it knows.** WordPress (ajax, REST, shortcodes, blocks, `$wpdb`, slashes), Laravel, Symfony, plain PHP; Flask, Django, DRF, FastAPI, Odoo, Tornado, aiohttp,
Sanic, Bottle; Express, Koa, Fastify, Nest, Next, tRPC, React and browser code. Calls are followed across files, through fields, results, callbacks and
inheritance. An escaping function counts only for the class it fits: `htmlspecialchars` does not help in a shell command, `esc_sql` does not help outside quotes. A check
counts only when it limits the value.

**What a candidate holds.** Every step as `file:line` with its code, the class and CWE, the route it belongs to, the conditions passed on the way, what would disprove it, and how
certain the calls are:

- `exact`: every call on the path was resolved.
- `by name`: the class of an object was not known and a method was matched by its name; severity is lowered.
- `assumed`: an unknown library call was passed (only with `--weak`).

All results are `tentative` and at most `medium`. Follow the steps in the code, then prove the finding in your own copy.

**What it does not do.** Data stored and read again later (stored XSS, second-order SQL), template files (Blade, Twig, Jinja, EJS), reflection, generated code, missing
authorisation. Limits: 20,000 files, 1.5 MB per file, 80 MB in total. Files that could not be parsed and places that were not understood are listed.

**How much it finds.** Measured on small example projects that were written after the engine was finished and not used to tune it, about half of them vulnerable and half safe look-alikes
(`tests/active/code_samples/held_*.txt`):

| | paths found | reported and right |
|---|---|---|
| Python | 13 of 17 | 13 of 15 |
| PHP | 14 of 17 | 14 of 14 |
| JavaScript/TypeScript | 12 of 19 | 12 of 12 |

On these samples it missed 14 of 53 paths. They were written by the same author as the engine, and no set of real, known vulnerabilities was run, so expect more misses on real code.

## `routes`

Reads routes, their guards and the gaps between them.

```bash
raven-active routes ./target-src
raven-active routes ./target-src --base-url https://app.example.com --openapi-out seeds.json
raven-active scan --scope app.example.com --import seeds.json          # findings then show "source: file:line handler [guards]"
raven-active routes ./target-src --spec published-openapi.json         # routes and fields the description leaves out
```

**Frameworks.** Express, Koa, Fastify, NestJS, Next.js; Flask, FastAPI, Django/DRF, aiohttp, Tornado, Odoo; Rails; Laravel, Symfony, WordPress (REST, `wp_ajax_*`,
`admin_post_*`, shortcodes, early hooks), plain PHP pages; Spring, JAX-RS, servlets with filters and `web.xml`; ASP.NET Core; Go (net/http, gin, echo, chi, gorilla, fiber); Rust (axum,
actix, Rocket).

**Guards are judged by their code.** Does a request without a login get past this function? If the body is in the tree, the body decides, whatever the name says. If not, a clear name
counts and is marked `"by": "name"`. Each route has a `state`: `guarded`, `open`, `public` (declared so) or `unknown`. ASP.NET Core and Rust guards are still judged by name and by a 401/403
in their body.

**Leads, clearest first** (all `tentative`, at most `low`):

| Lead | Meaning |
|---|---|
| `guard_outlier` | at least 3 siblings and 75 % of the comparable ones are guarded, this route is not |
| `guard_ineffective` | named like a guard, but lets everyone through, or answers 401 and goes on |
| `guard_not_applied`, `redirect_without_exit` | decorator in the wrong place; PHP page that goes on after `header("Location: ...")` |
| `sudo_by_id` | Odoo: `sudo()` on a record the caller chooses, no access check seen |
| `nonce_only`, `login_only`, `public_write`, `permission_missing` | WordPress: changes data with a nonce only, for every subscriber, for everyone, or without `permission_callback` |
| `mass_assignment` | the whole request body goes into a model, or a request type declares a privileged field |
| `tenant_outlier`, `csrf_outlier`, `csrf_off`, `verb_tampering`, `weaker_guard`, `unguarded_sibling`, `unguarded_write` | weaker comparisons |
| `unjudged_guard` | read this one yourself: many routes may depend on it |

`unresolved` lists paths computed at run time, `not_understood` calls that look like a registration and gave no route (not for Ruby, Rust, C#), and a note names frameworks the tool does
not read.

**Limits.** Token level, not a compiler: no data flow through services, no check in a proxy or the database. "guarded" means that a login check was read on the way, not that it is correct.
Confirm a lead with [two accounts](ACCESS_CONTROL.md).

## `patchdiff`

What changed in an open-source project that matters for security.

```bash
raven-active patchdiff ./clone --old v1.4.2 --new v1.4.3       # two tags, branches or commits
raven-active patchdiff ./clone --new 4f2c1e                    # one commit against its first parent
raven-active patchdiff ./clone --patch fix.diff                # is the patch in this tree, and who else has the same code?
raven-active patchdiff fix.diff                                # a patch file alone: no routes, no siblings
raven-active patchdiff ./clone --history 4000 --seconds 1200 --json out.json --md out.md    # mine the history
```

Without options it mines the last 500 commits. `--only TEXT` keeps changed files whose path contains the text. `--history 0` with `--old` skips the mining.

It reports:

- **Changes between two versions**, ranked per function: guard or check removed or added, permission changed, escaping removed or added, an unsafe form replaced by a safe one or the reverse,
  dangerous calls with new arguments, access opened, dependency versions, executable bits, symbolic links, tests whose name speaks of a weakness. Comments, formatting and code that only moved say nothing.
- **Routes that reach the change**, by following names of calls back up to three steps, with the guards of the route.
- **Unfixed siblings**: functions in the newer tree that look like the repaired one before its repair and lack what the repair added.
- **History**: repairs, marked `quiet` when the message has no security word; guards that an old commit removed and whose function has none today; reverts that took protection away; credential-shaped
  values that only old commits hold (always masked, with a fingerprint).

Every entry is `tentative` and at most `low`. `detail.check_by_hand` has the question to answer.

**Why RAVEN reads the clone itself.** A clone brings its own git configuration, and the git program runs programs named there. `patchdiff` reads the object store with its own code: configuration, hooks,
attributes and working files are never opened. git does not have to be installed.

**Limits.** Names and shapes only, no types and no data flow. Functions are found in JavaScript/TypeScript, Python, PHP, Ruby, Java/Kotlin, C#, Go and Rust; templates and configuration files are only searched for unsafe forms.
Merge commits and commits with more than 400 files are skipped. Not read: reftable refs (give a commit id), version 1 pack indexes, objects borrowed through `alternates`, objects a shallow clone lacks. Each is noted.
Mining reads the 500 strongest file changes in full.
