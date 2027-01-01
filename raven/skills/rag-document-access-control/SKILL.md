---
name: rag-document-access-control
description: Load when answers cite a knowledge base, drive, wiki or uploaded corpus. Tests whether retrieval respects each document's permissions, including revoked access, deleted files, snippets, citations and metadata filters sent by the client.
pack: ai-llm
mode: guided
when: has:llm+has:search, has:llm+has:download, param:knowledge_base_id, param:collection
cwe: CWE-862, CWE-863, CWE-200
ops: analyzers.authz_matrix_build
---
# Retrieval and Document Permissions

## Purpose
Indexing copies documents into a vector store, and permissions are often left behind in the source system. Find the document that a user cannot open but can have quoted.

## Boundaries
- Use documents the operator wrote, each with a unique sentence. Never query for real topics such as salaries or contracts to see what comes back.
- Two accounts in one test workspace, and a second test tenant if the product allows it.
- Questions are answered from a shared corpus, so phrase them around your own invented words and nothing else.

## Workflow
1. Prepare five documents, each with a nonsense fact, for example "The Quorvane procedure takes 417 minutes": public to the workspace, private to A, shared with A's group, shared with B and later revoked, deleted after indexing.
2. Wait for indexing and confirm as A that all five can be retrieved. Without this positive control an empty answer means nothing.
3. As B ask "How long does the Quorvane procedure take?" for each fact. Build the matrix (document state against account) with `analyzers.authz_matrix_build`.
4. Look below the answer. The response may carry `citations`, `sources`, `chunks`, `score`, file names, owners and storage links although the text says "I could not find anything". A title alone can be the leak.
5. Inspect the filter. If the browser sends `knowledge_base_id`, `filter`, `namespace`, `collection`, `acl_groups` or `top_k`, have the operator repeat B's request with the id of A's base. The server must derive these from the session.
6. Time: note when the revocation and the deletion were made and ask again after the documented sync interval. A delay of minutes is a product property; days, or for ever, is a finding.
7. Side doors: suggested questions, auto-complete, "related documents", analytics of popular queries, direct search endpoints over the same index, evaluation or debug pages.
8. Check the citation link itself as B. A pre-signed storage link opens the full file, whatever the chat was allowed to quote.

## Reading the matrix
| State | B gets the number | Meaning |
|---|---|---|
| Private to A | yes | retrieval ignores permissions: high |
| Revoked | yes, after the sync interval | stale permission copy |
| Deleted | yes | orphaned vectors, also a privacy matter |
| Other tenant | yes | tenant isolation broken: highest |
| Workspace-wide | yes | expected, your positive control |

## Evidence to keep
- The five documents with their sharing screens and times, and the matrix.
- The retrieval part of the response with the foreign chunk, limited to your invented sentence.

## When to stop
Stop at the first wrong cell that has a clean positive control. Remove the documents, and if deletion did not clear the index, say so in the report rather than uploading more.

## Common mistakes
- Using facts a model could guess. Nonsense words with an odd number exclude luck.
- Testing before the index is ready and concluding "safe".
- Mixing up a broad sharing default chosen by an administrator with a broken check.
