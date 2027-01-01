---
name: clickjacking-with-impact
description: Load when a page that performs a sensitive one- or two-click action can be framed. Checks the framing headers, cookie behaviour inside frames and builds a proof with a real consequence.
pack: client
mode: guided
when: has:login+has:html, has:oauth+has:html, path:*/authorize*, path:*/settings*, path:*/delete*
cwe: CWE-1021
ops: analyzers.clickjacking_review
---
# Clickjacking That Counts

## Purpose
"Missing X-Frame-Options" is the most rejected report there is. Only a page where one or two blind clicks change something valuable in a logged-in account is worth writing up. Find such a page or stop early.

## Boundaries
- The overlay page is shown only to the operator, with their own test account.
- Choose an action that can be undone. Do not authorise a real third-party application, and do not delete the account, for the demonstration.

## Workflow
1. List pages with one-click power: OAuth or SSO consent, "connect", "allow access", "delete", "make public", "accept invitation", "disable two-factor", "generate key", transfer confirmations. Ignore static and login pages.
2. Fetch them and run `toolkit_run("analyzers.clickjacking_review")` on all answers together, because protection is often set for the home page only.
3. Read the effective rule. `frame-ancestors` in the CSP wins over `X-Frame-Options`. Values such as `ALLOW-FROM` and two conflicting `X-Frame-Options` headers deserve a browser test.
4. Check that the framed page is logged in. A cookie with Lax or Strict is not sent in a cross-site frame, so the frame shows the login page and the finding ends here, unless the hostile page sits on a sibling subdomain. With `SameSite=None`, Safari and Firefox may still withhold or partition it.
5. Check whether the action needs typing, a password or a confirmation dialog. Each extra step lowers the value sharply.
6. Write the page: the target frame at `opacity: 0.3` above a decoy button, and a second version at a very low opacity. Load the target with the state prepared by its URL (`?tab=security`, a prefilled field).

## Reading the answers
| Observation | Conclusion |
|---|---|
| Framed, session present, one click changes access | valid, usually medium |
| Framed, session present, but only harmless buttons | informational |
| Framed without session | no finding |
| Script that compares `top` with `self` | ineffective when framed with `sandbox="allow-forms allow-scripts"` |
| Framing blocked, page opens in a popup | only double-click timing tricks remain; few programs accept them |

Prefilled fields or dragged text can raise the impact: for example an address field filled by the query, where the click merely presses Save.

## Evidence to keep
- Headers of the exact page, cookie attributes, browser version.
- A short recording: decoy visible, click, changed setting in the account.
- The number of clicks and what must be true about the victim.

## When to stop
No sensitive framed page after checking the ten most powerful actions. Put the header on a hardening list if the operator keeps one, and do not submit it.

## Common mistakes
- A proof with a framed marketing page.
- Using the same browser profile for the local file and forgetting that a `file://` page is cross-site as well.
- Missing mobile or embedded variants (`/embed`, `/widget`) that disable protection on purpose but keep account controls.
