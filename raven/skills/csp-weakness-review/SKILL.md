---
name: csp-weakness-review
description: Load when an injection exists but a Content-Security-Policy stands in its way, or when a policy looks too loose. Finds which allowed source, missing directive or nonce fault lets script run.
pack: client
mode: guided
when: header:content-security-policy, header:content-security-policy-report-only
cwe: CWE-693, CWE-79
tools: browser
ops: analyzers.csp, analyzers.csp_parse, analyzers.jsonp_callback_review, analyzers.reporting_endpoints_review
---
# CSP Weakness Review

## Purpose
Answer one question: given an HTML injection on this page, does the policy stop it? A loose policy without an injection is hardening advice and most programs close it. A bypass attached to your injection raises the severity from blocked to working.

## Boundaries
- Reading headers costs one request per page. Do not fetch gadget files from third-party CDNs through RAVEN; they are out of scope. The browser of the operator loads them during the final proof.
- Policies with a report address send a report for every violation. Keep failed attempts low, since somebody reads them.

## Workflow
1. Fetch the page twice. Run `toolkit_run("analyzers.csp")` on each and compare: header against `<meta>`, and the nonce between the two answers. Several policies apply together, so a source must pass all of them.
2. Skip the page if it is only `Content-Security-Policy-Report-Only`; nothing is blocked.
3. Establish which rule governs script. `script-src-elem` beats `script-src`, which beats `default-src`. With a nonce or hash present, `'unsafe-inline'` is ignored. With `'strict-dynamic'`, host names and `'self'` are ignored as well.
4. Go through the table, then test the candidate on the real injection, once, in the operator's browser. For plain inline payloads the `browser` tool in `domxss` mode answers the question, because it leaves CSP and Trusted Types active; gadget chains it does not know. The console names the directive that blocked it.

## Reading the answers
| In the policy | What it opens |
|---|---|
| `'unsafe-inline'` without nonce or hash | any injected handler |
| `'self'` with uploads, or a JSONP route on the same origin | your file or callback as a script |
| a broad CDN host (`cdnjs`, `unpkg`, `jsdelivr`) | old AngularJS and similar libraries that evaluate markup |
| a path such as `https://host/js/` plus an open redirect on any allowed host | paths are not checked after a redirect |
| `data:` or `blob:` in script sources | inline script under another name |
| no `base-uri` while scripts use relative URLs and a nonce | `<base>` moves those scripts to your host |
| no `object-src` and no `default-src` | legacy plugin content, rarely useful today |
| no `form-action` | an injected form can post a password field elsewhere; `default-src` does not cover it |
| nonce identical in both fetches, or served from a cache | read once, reuse |
| request text reflected inside the policy itself | `;` adds a directive, for example `script-src-elem` |

When script stays blocked, check data exits before giving up: `img-src`, `style-src` and `connect-src` decide what `css-injection-data-leak` could do.

## Evidence to keep
- The complete policy strings, page URL and fetch times.
- The injection, the allowed resource used, and the console without a violation.
- The one-line change that closes it.

## When to stop
Nonce fresh, `strict-dynamic` or a short exact host list, `base-uri` set: accept that script is blocked and report the injection with its real, lower impact.

## Common mistakes
- Filing "CSP missing" or "unsafe-inline" as a vulnerability of its own.
- Reading the policy of the home page when the injection is on another route.
- Expecting `frame-ancestors`, `sandbox` or `report-uri` to work in a `<meta>` policy; they are ignored there.
