---
name: source-to-sink-tracing
description: Load when you hold one interesting input in source code and need to know whether it reaches a dangerous operation in usable form. Forward tracing with a hop table, transformations and a harness for the disputed step.
pack: code-report
mode: offline
when: file:source
tools: code
---
# Source to Sink Tracing

## Purpose
Follow one attacker-controlled value forward, hop by hop, and end with a clear verdict: reaches the sink intact, reaches it altered, or dies at a named line. The result must let another person repeat the walk without you.

## Boundaries
- Harnesses run offline through `run_command`, contain only the copied function and use harmless inputs (a marker file, `id`, a canary string).
- If the function needs the real application to run, hand over to `local-lab-from-source` instead of installing dependencies in the sandbox.

## Workflow
1. State the start precisely: parameter name, type after framework parsing, and length or charset limits imposed before your code sees it. A JSON body may give an object or array where the developer expected a string.
   For Python, PHP and JavaScript `raven-active code --path ./src --only api/export.py --weak` may already print the way with `file:line` per step. Treat it as a draft of the table: `by name` and `assumed` mark the hops to check first, and its silence proves nothing.
2. Write a hop table. One row per assignment, call, store or return that carries the value:

| # | file:line | operation | value now | still controlled |
|---|---|---|---|---|
| 1 | api/export.py:41 | `name = request.args["name"]` | raw str | all |
| 2 | util/paths.py:12 | `name.replace("../", "")` | one pass strip | `....//` survives |
| 3 | util/paths.py:19 | `os.path.join(BASE, name)` | absolute wins | `/etc/hostname` |
| 4 | api/export.py:55 | `open(p)` | sink | yes |

3. Split at every branch and container. Values hide in `self.x`, context objects, thread locals, event payloads, ORM entities and callbacks. For dynamic dispatch list all implementations, then eliminate them one at a time with a reason.
4. Cross storage on purpose. If the value is written to a row, cache or file, grep for every reader of that column or key. The reader is often an admin page, an export job or a mail template.
5. At each validator answer three questions: does it reject or rewrite, does it see the same representation the sink will use, and does execution continue after failure? Logged-but-not-returned errors are common.
6. Look at order. Decode after check, trim after check, lower-case after check, and Unicode normalisation after check all reopen closed doors.
7. Settle doubts by running the smallest piece: copy hops 2 and 3 into a script with `write_file`, feed five inputs, save the output.
8. Close with one sentence: "Any signed-in user controls the full path passed to open() at api/export.py:55."

## Evidence to keep
- The hop table with line numbers from the recorded commit.
- Harness source, inputs and raw output.
- The branch conditions needed to get there, such as settings, feature flag or account type.

## When to stop
- The value is replaced by a constant, mapped through a closed list, parsed to an integer or bound as a parameter. Write down that line; it is a useful negative result.
- Three unresolved dynamic calls in a row mean static reading is the wrong tool: ask for a lab run.

## Common mistakes
- Skipping the framework hop. Routers decode percent-encoding once, and some merge query and body.
- Assuming a typed language makes the value harmless; a `String` id is still a path.
- Tracing the happy path only. Error handlers log, render and redirect with the same value.
- Losing track of which branch you are on: one table per branch.
