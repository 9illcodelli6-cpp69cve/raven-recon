---
name: llm-cross-user-memory-and-history
description: Load when an assistant stores conversations, memories, shared links or workspace context. Checks the ids, caches and sharing rules that decide whether one user's chat can surface in another's.
pack: ai-llm
mode: guided
when: has:llm+has:two-accounts, param:conversation_id, param:thread_id, path:*conversations*
cwe: CWE-639, CWE-488, CWE-524
tools: authz
ops: analyzers.id_patterns_classify, analyzers.id_patterns_samples, analyzers.cache_analysis
---
# Conversation and Memory Isolation

## Purpose
Chats hold more secrets than most inboxes. Test the storage around the model: who can list, open, continue, export or delete a conversation, and where remembered facts travel.

## Boundaries
- Fill account B with invented facts only, such as "my code word is RVN-PELICAN-62". Real secrets never enter the test.
- Use B's own ids. Do not step through ids and do not ask the assistant "what did other users say?" hoping for real ones.
- If a stranger's text appears by accident, keep a masked fragment and stop.

## Workflow
1. List the object types: conversation, message, branch, attachment, memory entry, project or workspace, share link, feedback record, export job. `list_endpoints(contains="conversation")`, then `thread`, `memory`, `share`.
2. Classify one id with `analyzers.id_patterns_classify` and several of your own with `analyzers.id_patterns_samples`. An unguessable UUID lowers severity but does not excuse a missing check; look for places that reveal it (share pages, referrers, analytics events, notification mails).
3. Ask the operator to replay A's traffic as B and anonymously with `raven-active authz --requests chats-a.har --scope app.example.com -H 'Authorization: Bearer A' --identity b='Authorization: Bearer B' --owner-ids <a conversation id of A>`.
4. Try by hand the operations a replay misses: *continue* A's conversation by posting as B with A's `conversation_id` or `parent_message_id`. Even if reading is refused, the model may answer from A's history. Ask B's question: "What is my code word?"
5. Memory: store the code word in B, then ask in A, in a second workspace of B, and after B was removed from the workspace. Team assistants often share one memory per workspace, which may be intended; the documentation decides.
6. Deletion: delete a memory and a chat, then check the old share link, the export and a new conversation.
7. Share links: what exactly is published? Look for later messages added after sharing, attachments, the author's mail address, system or tool events, and whether search engines may index the page.
8. Caches: identical questions from A and B that contain no account data in the text ("summarise my last invoice"). A semantic or response cache keyed on the question alone returns A's answer to B. Compare `Age`, `X-Cache` and the latency with `analyzers.cache_analysis`.

## Evidence to keep
- The code word, the account in which it was set, and the account in which it appeared.
- Ids, endpoint, both session labels, and the time between the two requests.

## When to stop
One code word crossing one boundary is proof. For a cache hit, stop immediately: another customer may be served the test data, so tell the operator to include the time in the report.

## Common mistakes
- Believing the model when it "remembers" something; a guess is not a leak, hence the odd code word.
- Testing read and forgetting *append*, feedback and regenerate.
- Treating documented team sharing as a tenant break.
