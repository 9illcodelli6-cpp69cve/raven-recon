# The Claude agent in the app

The **AI Agent** page runs Claude with RAVEN's tools. In Manual, the default, every request to a target and every command waits for your **Approve**. In Auto the guard in code decides; what it allows is in
[AUTOPILOT.md](AUTOPILOT.md#what-the-ai-agents-may-do-in-auto). Key, budget and turn limit are in **Settings, Claude**.

The page has a button or a field for each of this. The `POST` and `GET` lines below are the same over RAVEN's local API and need its session token.

## The approval card

- From top to bottom: what the agent says about the step, what runs if you approve, size and SHA-256 of the body or command, RAVEN's notes, the buttons.
- It shows the request **as it will be sent**: the address in its final spelling, all headers, the body. Of a body over 4,200 characters it shows the first 3,000 and the last 1,000 and says how many are missing. Under it
  stand the size and SHA-256 of the whole body, weighty fields in the missing part (`role`, `price`, `email` ...) with their value, JSON names that are given twice or written with escapes, and the file of the run that
  holds all of it. On the page a framed warning says so directly above *Approve*, and *Read the whole body* opens that file (its first 500,000 bytes).
- It takes no click in its first 0.6 seconds, so the second half of a double click cannot answer the next card.
- Characters that hide or reorder text are spelled out: `⟨U+202E⟩`. Arabic and other scripts stay as they are.
- What the agent says about the step is marked: *The agent says, not checked by RAVEN*.
- *Look twice* means: the request carries a value that came from another host.
- A command names the files it uses, with size and first lines.
- Your yes counts for exactly the call on the card.

In the terminal (`raven-sec agent`) everything from a target or a model stands behind a bar (`│`); type `all` to read a cut body whole.

## Write to a running agent

```
POST /api/v7/claude/agent/<id>/say           {"text": "leave /shop alone, look at the API"}
```

On the page: the box under the steps, Ctrl+Enter sends. The agent reads the message before its next turn. A message approves nothing and changes no limit. You can also write to an interrupted run and then resume it.

## Errors, and going on later

A busy or unreachable API is tried up to 5 times with growing pauses, each shown in the timeline. If that does not help, the run is `INTERRUPTED`, not lost:

```
POST /api/v7/claude/agent/<id>/resume        {}
```

On the page: **Resume the run**, while turns and money are left. It goes on in the same conversation with the money and turns that were left, also after a restart of RAVEN. It needs the same workspace and scope, and no Emergency Stop. Approvals are not carried over, and the Manual/Auto
switch counts as it is now. A cancelled run can be resumed the same way.

If RAVEN died while a call was running, nobody knows whether the target got it. RAVEN never sends it again by itself: Auto holds it for you, Manual asks with a warning on the card.

**No going in circles.** After three equal answers to the same call it is not run again. After 5 turns without anything new the agent is told; after 8 the run stops and can be resumed with a message from you.

## Notebook

The agent keeps facts (each tied to an observation such as `obs-12`), dead ends and open leads. They stand above the steps of the run, next to what it could not prove; `obs-12` jumps to that result. In a long run, from about 120,000 tokens, old tool results are replaced by the
notebook and a list of all calls; any result can still be read again.

## Findings need proof

`record_finding` only takes a finding whose quote is in an answer RAVEN itself received, which is not just the agent's own input coming back, and which is missing in the answer to a control request (not needed for `exposure` and
`misconfiguration`). Everything else is kept in the run as an *unproven note* with what is missing.

It is still a candidate. The check shows that the answer was real, not that it is a vulnerability.

## Costs

Every Claude call (agent, chat, key test; app and terminal) is written to `claude/costs.db` in your data folder: time, kind, run id, tokens, dollars, no content. An optional limit per day is off by default: **Settings, Claude, Daily limit**, or

```
POST /api/v7/claude/settings                 {"daily_cap_usd": 5}      (null = no limit)
GET  /api/v7/claude/status                   -> costs: today_usd, daily_cap_usd, days
```

Before a call its worst case is reserved, so several runs at once cannot pass the limit, and you stop a little below it. A call that got lost counts with its worst case, because it may have been billed. Dollars are
estimated from list prices; Anthropic's console has the real bill. In Manual the prompt cache is kept for one hour, because you may take longer than five minutes to answer a card.

## What was not tried

None of this was run against the real API in the build environment: the tests use a scripted client. The page was tested in Node on a small stand-in for the DOM and against the running local server; its look, wrapping and a screen reader are unchecked.
