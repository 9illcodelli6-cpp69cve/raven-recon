---
name: xpath-injection
description: Load when input selects nodes in an XML file or XML database, typical for older portals, SOAP back ends, device panels and XSLT driven sites. Covers lower-case conditions, functions that only XPath has, and version differences.
pack: injection
mode: auto
when: has:xml+has:params, has:xml+has:login, param:xpath*, param:node*, tech:*exist-db*, tech:*marklogic*
cwe: CWE-643
checks: xpathi.error, xpathi.boolean
ops: analyzers.xpath_injection_surface, analyzers.error_leak
---
# XPath and XQuery Injection

## Purpose
An XPath expression looks like SQL from outside: quoted strings, `and`, `or`. Two differences matter. Operators are case-sensitive and lower-case, so scanners built for SQL stay silent. And there are no user rights inside the document, so one injectable expression can address every node of the file.

## Boundaries
- Conditions are joined with `and`. With `or` a login expression returns the first user in the file, commonly an administrator.
- Count and measure rather than print: `string-length` and `count` answer yes or no without exposing content.
- `doc()` and `unparsed-text()` fetch resources. Aim them at the operator's listener only, and only when the program accepts out-of-band tests.

## Workflow
1. Spot candidates with `toolkit_run("analyzers.xpath_injection_surface", ...)`, and look for `.xml`, `.xsl`, `transform`, SOAP faults, and products that store users in an XML file.
2. `active_scan(urls, checks=["xpathi.error", "xpathi.boolean"])`. Both use `starts-with('1234','1234')` inside `and` conditions, which SQL cannot parse, so a hit is already told apart from SQL injection. Positions such as `item[7]` and values used as element names are not covered: take step 4 for those.
3. Quote test through `http_request`: `chairs'`, `chairs''` and `chairs"`. In XPath 1.0 a doubled quote is *not* an escape, so `''` still breaks. In SQL it heals. This is the quickest way to tell them apart (XPath 2.0 does accept doubling, so go on to step 5 if it heals).
4. Condition pair:
   - `chairs' and '5'='5` keeps the answer
   - `chairs' and '5'='6` empties it
   - number context: `3 and 5=5` is not equal to node 3, use `3][5=5` against `3][5=6`
5. Language proof: `chairs' and string-length('zq')=2 and '5'='5`. SQL reads the hyphen as minus and fails.
6. Version: `chairs' and lower-case('ZQ')='zq' and '5'='5` works from XPath 2.0 onwards; 1.0 has no `lower-case()`.
7. At a login, place the pair in the user field next to your own credentials. Show that a false condition refuses correct credentials, which proves the injection without entering a foreign account.
8. Inside `contains(name, 'VALUE')` close the function first: `chairs') and ('5'='5`.

## Reading the answers
| Message | Platform |
|---|---|
| `XPathException`, `has an invalid token` | .NET |
| `SimpleXMLElement::xpath(): Invalid expression`, `Invalid predicate` | PHP with libxml2 |
| `javax.xml.xpath.XPathExpressionException`, `javax.xml.transform.TransformerException` | Java |
| `XPST0003` | XPath 2.0 or XQuery processor (static syntax error) |
| `Expression must evaluate to a node-set` | quote context is right, structure is not |

## Evidence to keep
- True and false pair, plus the `string-length` variant as language proof.
- The expression as reconstructed, for example `//user[name='…' and pass='…']`.
- What kind of data the document evidently holds, judged from pages you may see.

## When to stop
Pair and language proof agree. Walking the tree with `name(/*[1])` is extraction; one call to `count(/*)=1` shows that the root is reachable, and this is as far as it goes.

## Common mistakes
- Sending `AND` in capitals or a `--` comment. XPath 1.0 has no comments; 2.0 uses `(: :)`.
- Filing it as SQL injection because of the quote, which sends the developers to the wrong fix. The right one is variable binding or a strict allow-list.
- Overlooking XQuery databases, where the same hole can reach update functions.
