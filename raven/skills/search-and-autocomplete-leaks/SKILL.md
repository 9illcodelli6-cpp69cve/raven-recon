---
name: search-and-autocomplete-leaks
description: Load when search, filters, autocomplete, mentions or counters exist. Tests whether results, highlights, totals or sort order reveal objects and fields that the user cannot open.
pack: access-logic
mode: guided
when: has:search+has:login, has:search+has:api, param:autocomplete, param:suggest, path:*autocomplete*, path:*suggest*, path:*typeahead*
cwe: CWE-200, CWE-863
tools: authz, params
ops: analyzers.json_diff_compare, analyzers.pii_scan_signals
---
# Search as a Side Door

## Purpose
A search index holds copies of everything and knows permissions only if somebody taught it. Plant a word in a private object, then look for it with an account that has no access, in the results and in everything around them.

## Boundaries
- Queries use your planted words. Do not search for real names, e-mail addresses, "password" or similar terms.
- In people search look up your second account only. A single-letter query that returns strangers is stopped after that one answer.
- Character-by-character extraction is shown on two or three characters of a value you planted, not on a real one.

## Workflow
1. As A, store unique words in different places: title, body, comment, attachment name, text inside an attachment, a private field, a tag, an archived item. Give indexing a few minutes, and confirm as A that the search finds them.
2. As B, query each word on every route: main search, quick search, `@` mention, "move to" picker, assignee picker, global command menu, mobile API, GraphQL `search`.
3. Read more than the hits:

| Part of the answer | What it can reveal |
|---|---|
| `total`, `count`, facets | existence and frequency |
| `highlight`, `snippet` | the sentence around the word |
| `suggest`, "did you mean" | terms from private documents |
| title visible, document gives 403 | the title itself |
| response time | weak; avoid it as the only proof |
| recent and popular searches | words typed by other users |

4. Filters on fields that are not shown. If `?filter[email]=x` or `sort=salary` is accepted on a list without those fields, then the number or the order of results answers yes-or-no questions. Operators such as `startsWith`, `like`, `gte` and `__contains` turn that into reading. Confirm with your planted value: a correct prefix returns 1, a wrong one 0.
5. Search syntax passed through to the engine: `title:word`, `_exists_:field`, `owner:me`, quotation marks, `*`. An engine error that names Elasticsearch, Solr or Algolia tells you which syntax to read up on.
6. Hosted search in the browser: Algolia and similar services use a public key with restrictions built in. Decode a secured key (it is Base64) and check whether `filters` are fixed inside it. If the filter is only a parameter in the request, B can drop it. Check that the service's host is in scope before sending anything.
7. After deletion or a change to private, repeat A's word as B. An index often lags or keeps the entry for good.

## Evidence to keep
- Proof that B cannot open the object, and the search answer with the planted word, from the same minute.
- For the yes-or-no variant: the two queries and the two counts.

## When to stop
When the planted word, or a proven prefix of it, appears for B. Do not reconstruct a complete field.

## Common mistakes
- Testing before the index has caught up and noting "safe".
- Treating a public directory of users as a leak.
- Overlooking that A had shared the item with B in a former test.
