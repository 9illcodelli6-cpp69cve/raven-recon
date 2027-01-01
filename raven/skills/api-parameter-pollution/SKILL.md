---
name: api-parameter-pollution
description: Load when a request passes through more than one component, such as a gateway, a signature check or a backend call, and a repeated or misplaced parameter could be read differently by each. Includes duplicate JSON keys and injection into backend query strings.
pack: api
mode: guided
when: has:api+has:params, has:payment+has:params, has:oauth+has:params
cwe: CWE-235, CWE-74
ops: analyzers.param_pollution_review, reqlab.query_diff, reqlab.textdiff_responses
---
# API Parameter Pollution

## Purpose
Two readers, two opinions about which value counts. The bug exists only when the component that decides (ownership check, signature, price lookup) reads one copy and the component that acts reads the other.

## Boundaries
- Every second value is an object of your other test account, never a stranger's id.
- On payment or signed links use the sandbox mode, or stop at the point where the mismatch is visible and nothing has been charged.

## Workflow
1. Run `analyzers.param_pollution_review` on recorded traffic: it lists names already sent twice, or in both query and body.
2. Learn precedence with a harmless visible parameter (`lang`, `q`, `page`): `q=ravenone&q=raventwo`. Note first, last, joined or array.
3. Predict the backend from the table, then ask who else reads the parameter before it. Same precedence on both sides means no issue.
4. Duplicate the parameter that is checked, own value first and the other account's value second, then swapped. Try the same in different places: path and query, query and body, body and header.
5. JSON: `{"account":"OWN","account":"OTHER"}`. RFC 8259 leaves duplicates undefined; most parsers keep the last, some streaming validators look at the first. Also send a scalar as an array (`"account":["OWN","OTHER"]`).
6. Backend query injection is a separate case. When your value is pasted into an internal URL, `%26` and `%23` decide its structure. Send `name=raven%23` and `name=raven%26status%3Dx`; a changed result, missing later parameters or an upstream error shows that the value was not encoded.
7. For each difference show the consequence with both of your accounts.

## Default precedence
| Stack | `a=1&a=2` read as scalar |
|---|---|
| PHP, Django, Rails, Starlette/FastAPI | `2` |
| Servlet `getParameter`, Go `Query().Get`, Werkzeug/Flask | `1` |
| ASP.NET `Request.QueryString["a"]` | `1,2` |
| ASP.NET MVC and Core, bound to a scalar argument | `1` |
| Express with the usual parser | `["1","2"]` |
| Spring `@RequestParam String` | `1,2` |

Application code can override all of these, so measure.

## Evidence to keep
- The precedence probe of each component you claim to distinguish.
- The request with both values, and the effect on the second account's object.
- For backend injection: the pair `raven` against `raven%23` with otherwise equal requests.

## When to stop
Stop after the ordinary duplicate, the swapped order and one cross-location try per sensitive parameter. Without a second reader there is nothing left to find.

## Common mistakes
- Reporting that the server "accepts duplicate parameters".
- Ignoring arrays: in Node an unexpected array makes `includes` and `length` checks behave differently, which is often the actual bug.
- Using a proxy or client that silently merges duplicates before sending.
