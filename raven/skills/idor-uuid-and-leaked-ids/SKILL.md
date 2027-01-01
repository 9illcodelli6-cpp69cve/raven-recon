---
name: idor-uuid-and-leaked-ids
description: Load when objects are addressed by UUID, ObjectId, ULID, hash or encoded ids, so that guessing is off the table and the question becomes where another user's id leaks.
pack: access-logic
mode: guided
when: param:uuid, param:guid, path:*uuid*, has:api+has:json+has:two-accounts
cwe: CWE-639, CWE-200
tools: authz, history, proxy
ops: reqlab.uuid_inspect, analyzers.id_patterns_classify
---
# Unguessable Identifiers

## Purpose
A missing ownership check behind a random id is still a broken check, but triagers ask one question: how does an attacker get the id? This skill answers it with a concrete source, or tells you that none exists.

## Boundaries
- Prove the access with the id of your second account. Prove the leak with a place where that same id appears to account A.
- Ids of other people found in archives or search results are not to be opened. Record that the source exists.

## Workflow
1. Classify the id with `reqlab.uuid_inspect` or `analyzers.id_patterns_classify`.
2. Test the access first: B asks for A's object. If B is refused, a leak of the id is worth nothing and you are done.
3. If B succeeds, search A's id in everything B can see. Good hiding places:
   - member lists, mentions, comments, "assigned to" pickers, autocomplete answers
   - avatar and attachment URLs such as `/u/<uuid>/avatar.png`
   - public profiles, shared links, embed code, page source (`__NEXT_DATA__`, hydration JSON)
   - invitation mails, unsubscribe links, calendar files, exported documents
   - error texts ("already belongs to workspace ...") and redirect targets
   - archived URLs of the host: `raven-active history app.example.com --scope app.example.com` lists them without touching the target's data
   When the operator browses as B through `raven-active proxy ./rec --scope app.example.com --label b --browser`, `raven-active proxy ./rec --trace A_OBJECT_ID` names the first answer that showed the id.
4. Look for a resolver that turns something public into an id: `/users/by-email`, `/lookup?handle=`, a 409 answer to an invitation.
5. Decode wrappers before you call an id random. Base64 of `User:123` is a GraphQL global id, Hashids and Sqids are encodings with a public algorithm, and `gid://app/Order/5` is a Rails GlobalID.

## Reading the answers
| Format | What it gives away |
|---|---|
| UUID version 4 | 122 random bits, needs a leak |
| UUID version 1 | timestamp, clock sequence and node; neighbours from the same host lie close together |
| UUID version 7, ULID | creation time in milliseconds, the rest random |
| MongoDB ObjectId | seconds, a value fixed per process, a 3-byte counter |
| Snowflake | milliseconds, machine, sequence |
| MD5 or SHA-1 of a number or an e-mail | as guessable as its input; verify with your own |

For time-based formats, argue predictability from two ids that you created a second apart. Do not test predicted values against the server.

## Evidence to keep
- The request in which B sees A's id during normal use, followed by the request in which B uses it. In this order the report explains itself.
- For a decodable id: the encoded value, the decoded value, your own account number.

## When to stop
- No leak after the places above: report only if the program accepts findings that need a known id, and state the precondition honestly with high attack complexity.

## Common mistakes
- Writing "UUIDs can be brute-forced". They cannot.
- Giving up because the id is random. Most multi-user products show ids of members to each other.
- Treating a capability URL, where knowledge of the link is the permission, as a bug. See `shared-link-permissions`.
