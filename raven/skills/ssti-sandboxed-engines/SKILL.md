---
name: ssti-sandboxed-engines
description: Load after template evaluation is proven, to rate it. Covers what each engine exposes by default, which sandbox or policy settings matter, benign capability questions, and the point where proof of evaluation ends.
pack: injection
mode: guided
when: tech:*twig*, tech:*jinja*, tech:*flask*, tech:*freemarker*, tech:*liquid*, tech:*handlebars*, tech:*velocity*
cwe: CWE-1336, CWE-94
checks: ssti.eval
---
# Rating a Template Injection

## Purpose
"Evaluates 7*7" ranges from harmless (Liquid in a shop theme) to full server compromise (raw Jinja2). This playbook collects the facts that place a proven injection on that scale, while staying on the harmless side of the line.

## Boundaries
- Evaluation is already proven. What remains are yes/no questions about capability, asked with values that reveal nothing.
- Do not print `config`, `settings`, `self`, `_context`, `env` or a whole data model. In Flask `{{config}}` contains `SECRET_KEY`; one careless line copies a secret into your logs.
- No command, no file read, no published gadget chain on a live target. If the program asks for a demonstration of code execution, the operator obtains that in writing and runs a single agreed command.

## Workflow
1. Determine whether writing templates is a product feature. Mail builders, CMS themes and notification editors let customers do this on purpose; then only a sandbox escape or cross-tenant data counts.
2. Ask the capability questions below through `http_request`, one per request.
3. Look up advisories for the exact engine version: `search_trusted("Twig sandbox advisory")`. Versions come from exposed manifests or error pages, never from guesswork.
4. If the same engine and version can be installed, have the operator reproduce it in a lab with default settings. What works there, plus the live capability answers, makes the impact argument without touching the target.

## Capability by engine
| Engine | Harmless question | Reading |
|---|---|---|
| Jinja2 | `{{ ''.__class__ }}` prints `<class 'str'>` | attributes reachable, treat as code execution |
| Jinja2 `SandboxedEnvironment` | the same prints nothing or raises `SecurityError` | underscore access is blocked |
| Twig | `{{ [1]\|map('zqf')\|join }}`, an invented function | "undefined function zqf" in the error: string callbacks are open; "must be a Closure in sandbox mode": the sandbox is on |
| FreeMarker | `${"freemarker.template.SimpleScalar"?new("zq")}` prints zq | `?new` is open, the default of a plain configuration; `SAFER_RESOLVER` would still bar the dangerous classes, so ask for that setting in the report |
| Velocity | `#set($s='')$s.getClass().getSimpleName()` | `String` means reflection is open; the reference printed back as text means `SecureUberspector` is on |
| Smarty 3 and later | `{$smarty.version}` | the version decides; `{php}` is gone unless SmartyBC is used |
| Handlebars, Mustache | lookup of `constructor` gives nothing | prototype access is denied since Handlebars 4.6 |
| Liquid, Django | no method calls with arguments | look for exposed objects, not execution |
| ERB, EJS, Mako, Razor | none needed | the template language *is* the host language |

## Evidence to keep
- The capability answer as the server printed it, and the engine's documented default.
- Who can reach the template: anonymous visitor, customer, or administrator only.
- Lab notes, clearly marked as lab, with version and configuration.

## When to stop
- The language gives host-language access by design: write the report. Nothing further convinces a triager more.
- The sandbox holds on the questions above and no advisory fits the version: report evaluation with its real, limited effect, or drop it if it is a feature.

## Common mistakes
- Pasting a well-known chain first. It lands in alerts, may crash the worker, and oversteps most programs.
- Claiming remote code execution for a logic-less engine.
- Reporting template editing by an administrator who can install plugins anyway.
- Overlooking data exposure: objects in scope, such as another tenant's order, can matter in a perfect sandbox.
