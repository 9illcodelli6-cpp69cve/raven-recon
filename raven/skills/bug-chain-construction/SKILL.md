---
name: bug-chain-construction
description: Load when single findings look weak alone but may combine, or when a strong bug has a condition that another one could remove. Joins what one step gives with what the next one needs.
pack: code-report
mode: guided
when: always
tools: chains
ops: reportkit.cvss_score, reportkit.hunt_coverage_summary
---
# Bug Chain Construction

## Purpose
Connect primitives on paper first, then prove the shortest complete path with your own accounts. A chain counts when each link was shown and the output of one is literally the input of the next.

## Boundaries
- Every link stays in scope, including its host. An out-of-scope step breaks the chain, however elegant.
- Combining never widens permission: writes, races and cache tests still need the operator's approval, one by one.
- The chain ends at the first proof of the final effect on a test account. No admin session is taken over, and access that results is not used to look around.

## Workflow
1. List what is in hand from `list_findings` and the notes, also rejected "informational" items. Write each as gives / needs:

| Primitive | Gives | Needs |
|---|---|---|
| Open redirect on the login host | attacker receives the URL | something valuable in that URL |
| Loose `redirect_uri` path match | code sent to another page of the same host | a page that forwards or leaks it |
| Self-XSS | script in own session | victim ends up in the attacker's session |
| Login CSRF | victim signed in as attacker | a stored payload there |
| Id leak in search results | valid UUIDs | an endpoint without ownership check |
| Cache stores error pages | one answer for everybody | attacker-controlled reflection |
| Host header trusted | foreign link in mail | reset flow |
| File write with fixed name | content on the server | a reader that interprets it |
| SSRF with GET only | internal reachability | internal service that acts on GET |

   `raven-active chains --findings scan.json --more crawl.json --scope-hosts '*.example.com' --report` compares saved results with a table of known chains, offline. Every suggestion names the missing proof and what would refute it. It knows only what the files hold, so your notes come on top.
2. Work backwards from a goal worth reporting: read of another tenant, account takeover, money, code execution. Which "gives" gets there, and what does it need?
3. Look for cheap missing links. The team may refuse a redirect alone, but it is precisely what the OAuth step lacks. Re-read old informational notes for that reason.
4. Check the joints, as chains break there: same origin or only same site, cookie `SameSite`, referrer policy, token lifetime, browser behaviour, user role, the order in time.
5. Test links one at a time, then end to end once, with attacker and victim accounts both yours and in separate browser profiles. Count the victim's clicks.
6. Remove links that are not needed. A three-step path that also works in two is a better report.
7. Decide on filing. Independent root causes that matter alone may be separate reports, if the rules allow it; otherwise one report led by the final effect. Ask the operator, and never file both the parts and the whole without saying so.
8. Rate the end effect with the conditions of the whole path: highest complexity, all user interaction.

## Evidence to keep
- One exchange per link, with the value that is handed over marked in both.
- An uninterrupted end-to-end run with times.
- A sentence per link saying which fix would break the path.

## When to stop
- A link needs luck, a cooperative victim or more than a couple of clicks.
- Two sessions without closing the gap: file the strong part alone, mention the possibility in one line, and keep the sketch.

## Common mistakes
- A diagram with one arrow called "then the attacker obtains".
- Holding back a serious bug for weeks to make it prettier.
- Testing both roles in one browser, where shared cookies create a fake success.
