---
name: code-evaluation-features
description: Load when a product offers formulas, rules, calculated fields, filters, scripts or workflow conditions that customers write. Covers naming the interpreter behind the feature, questions about its sandbox, and deciding feature or flaw.
pack: injection
mode: guided
when: param:*formula*, param:*expression*, param:*script*, param:*rule*, path:*/calculat*, path:*/workflow*, path:*/automation*
cwe: CWE-94, CWE-95
checks: evali.expression
ops: analyzers.error_leak
---
# Formula and Script Features

## Purpose
Here `7*6 = 42` is no finding, since computing is what the product sells. The open question is what stands behind the field: a small parser written for formulas, or a general language with a thin fence. Name it, test the fence from the inside with harmless questions, and compare the result with the documentation.

## Boundaries
- Work in your own workspace, with a rule that no other user's data triggers.
- No loops, recursion, large powers or huge strings: evaluation often runs on shared workers.
- Questions end at "is this object reachable?". Do not call it, do not read environment variables, do not open files or sockets from inside the interpreter.

## Workflow
1. Read the public function reference. Everything listed is allowed; you are searching for what is missing from it.
2. Classify the interpreter with expressions whose results differ by language:

| Expression | JavaScript | Python | Java (MVEL, JEXL) | Spreadsheet style |
|---|---|---|---|---|
| `'3'*4` | 12 | `3333` | 12 or an error | 12 or error |
| `7/2` | 3.5 | 3.5 | 3 in JEXL | 3.5 |
| `7//2` | comment, 7 | 3 | comment or error | error |
| `2^3` | 1 | 1 | differs by engine | 8 |
| `1==1.0` | true | True | true | error, `=` is used |
| `typeof 1` | number | error | error | error |

   The check `evali.expression` sends one such expression per language family, a product between two joined random strings. On a field that is *meant* to compute, a hit only names the family. On any other parameter of the same product it is a finding, so scan those.
3. Use errors: an unbalanced bracket mostly yields a parser name (`SyntaxError`, `org.mvel2.CompileException`, `NCalc.EvaluationException`, `lua: [string "..."]`).
4. Ask about the fence, in one expression each:
   - JavaScript: `typeof process`, `typeof require`, `typeof constructor`, `typeof this`
   - Python: `__name__`, `type(1).__name__`
   - JVM: `Math.max(2,9)`, then `"zq".getClass().getName()`
   - Lua: `type(os)`, `type(io)`
5. Evaluate what runs *where*. An expression computed in the browser preview and again on the server may use two engines; compare the saved result.
6. Cross the tenancy line on paper: does the evaluation context contain objects from other customers, such as a global cache or an `org` list? Check with two own workspaces.
7. Look up the sandbox library: Node's `vm` module is documented as not being a security boundary, and `vm2` has a long record of escapes: it was declared discontinued in 2023, releases resumed later, and 3.10.2 fixed one more (CVE-2026-22709). Compare the version.

## Judging the result
| Found | Conclusion |
|---|---|
| Documented functions only, own parser | feature, finished |
| General language, `process` or class access reachable | serious; impact reproduced in a lab |
| General language in an isolated container without secrets or network | check the vendor's stated model, possibly by design |
| Formula stored by one user, evaluated with another's rights | privilege problem, even with a perfect sandbox |

## Evidence to keep
- Expression and result table, and the sentence of the documentation that promises less.
- Who can write the formula, and under whose identity it runs.

## When to stop
As soon as an undocumented object of the host language answers a `typeof` or type question. The next step would be execution: describe it, and let the operator arrange it with the program if wanted.

## Common mistakes
- Reporting arithmetic.
- Taking a feature sold as "run your own code" for an injection.
- Ignoring the evaluator in import files: the same formula inside an uploaded template may skip the editor's validation.
