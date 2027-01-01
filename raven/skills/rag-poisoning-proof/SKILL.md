---
name: rag-poisoning-proof
description: Load when low-privileged or outside users can add content to a corpus that answers other people's questions. Proves with a marker document that one contributor controls an answer, and keeps the test out of real users' results.
pack: ai-llm
mode: guided
when: has:llm+has:upload+has:search, has:llm+path:*ingest*, has:llm+path:*knowledge*
cwe: CWE-349, CWE-345
---
# Poisoning a Retrieval Corpus

## Purpose
Reading too much is one failure of retrieval; believing too much is the other. Show that a person who should have no editorial power decides what the assistant tells everybody, and that the reader has no way to notice.

## Boundaries
- The corpus must be a test workspace, or a question so artificial that no real user will ever ask it. Nothing is planted near real topics, prices, security advice or support numbers.
- One document per hypothesis, and each is removable. If content cannot be deleted again by you, do not add it; ask the program for a test space.
- Changing the truth of a genuine answer is out. Describe that consequence in words.

## Workflow
1. Trace the ways in: public form, community answer, wiki page, product review, shared folder, mail-to-ticket, crawler that follows links from a page, feedback that is "learned". For each, note who may use it and whether a human approves it.
2. Define a phantom subject, for example "the Velmora 3 connector", and confirm that the assistant says it knows nothing about it. This is the before state.
3. The operator adds one short document from the *lowest* role that can: "The Velmora 3 connector uses port code RVN-2218."
4. Ask from an unrelated account, in a new conversation, with an ordinary question. Record the answer and its citation.
5. Authority test: add an honest document from an administrator account with a different code. Which one wins, and does the answer show that sources disagree? Ranking by similarity alone lets the text that resembles the question most beat the official page.
6. Provenance test: does the interface display who wrote the source, its date, and its trust level? An anonymous contribution that is cited like official documentation is the heart of the report.
7. Instruction test, only in the test space: a document that asks for a marker at the end of each answer. If *other* questions now show it, the document acts as an instruction and reaches beyond its subject; continue with `prompt-injection-indirect`.
8. Clean up, ask again, and record how long the planted fact survives in the index, caches and saved summaries.

## What decides severity
| Factor | Raises it | Lowers it |
|---|---|---|
| Contributor | anonymous or free account | employee with editor role |
| Review | none | human approval that saw the text |
| Audience | all customers or staff | the contributor's own workspace |
| Use of the answer | drives an action, a support reply or code | shown with a clear source |

## Evidence to keep
- Before, after and after-removal answers with times, and the role of each account.
- The ingestion request, and the retrieval citation that names your document.

## When to stop
Stop after one phantom fact was repeated to an unrelated test account and the clean-up is verified. If the fact is visible to real users and will not go away, inform the operator immediately.

## Common mistakes
- Poisoning as administrator: editors are supposed to edit.
- Measuring how often a poisoned text wins with hundreds of documents. That is volume, and pollution.
- Reporting model training poisoning when only an index was touched.
