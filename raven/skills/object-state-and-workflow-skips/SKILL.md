---
name: object-state-and-workflow-skips
description: Load for multi-step processes such as order, approval, onboarding, booking or refund. Derives the state machine from traffic and tests forbidden transitions with your own objects.
pack: access-logic
mode: guided
when: param:step, param:status, param:state+has:form, path:*approve*, path:*/checkout*, path:*onboarding*
cwe: CWE-841, CWE-372
tools: jsrecon
ops: analyzers.endpoint_graph_map, reqlab.collection_plan
---
# State Machines and Skipped Steps

## Purpose
Every process has an order of steps that the interface enforces. Find the transitions that the server accepts although the business would never allow them, and show what somebody gains by using them.

## Boundaries
- Use objects that exist only for the test. Nothing may reach fulfilment: no parcel, no payout, no message to a reviewer.
- Sandbox payment data only, where the program provides it. Without a sandbox stop before the paying step.
- Approval queues are read by people. Say so to the operator before something lands there.

## Workflow
1. Walk the process once in the normal way. Write one line per request: state before, action, state after, role. `analyzers.endpoint_graph_map` helps to group the routes.
2. Collect all state names, also those you never saw: an enum in the bundle, `status` filters in lists, error texts ("cannot cancel a shipped order"). Each unseen name is a transition worth trying.
3. Draw the table of states and actions and mark the cells that must be impossible. Choose those with a gain:

| Pattern | Example | Gain |
|---|---|---|
| skip | final confirm without the verification call | unverified account with full rights |
| repeat | second `complete` on a finished task | double reward |
| reverse | edit after approval | approved content replaced |
| sideways | cancel after use | service and refund |
| self-approval | requester calls `/approve` | control of two persons lost |
| direct assignment | `PATCH {"status":"approved"}` | any state at will |
| stale form | submit an old step after the data changed | old price or old terms |

4. Test one cell with one request, then read the object again through its owner's view. A 200 that leaves the state unchanged is nothing.
5. Separate flags from state: `onboarding_completed`, `kyc_passed`, `terms_accepted` are often written by the client. Set yours and check whether a protected function opens.
6. Two objects at once: use the token or `session_id` of a finished process with the identifier of an unfinished one.
7. Parallel transitions (cancel and ship in the same moment) go to `limited-action-race`.

## Evidence to keep
- The table with the tested cell marked, and the sentence in the product's documentation or terms that forbids it.
- Object history or audit trail showing the impossible order of events with times.

## When to stop
When one forbidden transition yields an effect with value. Do not complete the chain up to goods or money: describe the next step and let the program confirm it. Return the objects to a closed state.

## Common mistakes
- Skipping a page rather than a server-side step. If the server sets the same state later by itself, nothing was skipped.
- Reporting a step that is optional by design, such as a profile questionnaire.
- Missing that a nightly job corrects the state; look again the next day before you claim lasting effect.
