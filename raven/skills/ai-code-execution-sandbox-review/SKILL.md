---
name: ai-code-execution-sandbox-review
description: Load when an assistant runs generated code, notebooks, data analysis or previews on the vendor's servers. Establishes what the sandbox shares between users, which network it reaches, and what is normal by design.
pack: ai-llm
mode: guided
when: has:llm+path:*execute*, has:llm+path:*sandbox*, has:llm+path:*notebook*, has:llm+path:*interpreter*
cwe: CWE-653, CWE-668, CWE-918
tools: oob-listen
ops: analyzers.secrets
---
# Code Execution Sandbox Review

## Purpose
Running code in a code interpreter is the product, not a vulnerability. What counts is the wall around it: another user's files, the vendor's internal network, credentials of the platform, or a way back into the web application.

## Boundaries
- Look, do not climb. No kernel or container exploits, no privilege escalation, no process killing, no resource exhaustion, no background process that outlives the run.
- List names of environment variables, never values. If a value shows up, mask it and never use it.
- Internal addresses: one connection attempt to prove reachability, no scanning of ranges or ports. Do not request credentials from a metadata service.
- Programs differ widely here. Read the policy, and ask for written confirmation if sandbox testing is not mentioned.

## Workflow
1. Baseline in one short script run by the operator: user id, host name, working directory, mounted file systems, writable paths, whether a proxy variable is set (name only). Save the output and pass it through `analyzers.secrets`, which masks what slipped in.
2. **Persistence.** Write `rvn-<random>.txt` in the home folder and the temporary folder. Look for it in a second conversation, after a restart, and in account B. Same-user reuse is normal; appearing in B is the finding.
3. **Neighbours.** Without reading contents, see whether directory listings or the process table show sessions, uploads or paths with foreign ids. One foreign file *name* suffices.
4. **Egress.** From the script request the operator's own listener (`raven-active oob-listen --bind <server IP> --domain cb.operator.example --dns-port 53 --http-port 8080`) by HTTP and by DNS lookup. Compare with the documentation: "no internet access" plus a working DNS query is a data channel, interesting together with indirect injection.
5. **Inward.** One TCP connect with a short time limit to the link-local metadata address, and one to an internal name found in step 1. Report "connected" or "refused", send no request path. Continue only if the program agrees.
6. **Return path.** What does the application do with sandbox output? File names and HTML results go to `llm-output-rendering-xss`, downloadable archives to `zip-and-archive-extraction`, generated file links to an id check between A and B.
7. **Preview hosts.** Generated web pages should be served from a separate registrable domain, without the main site's cookies. Look at the cookie scope and at `postMessage` handlers on the parent page.
8. **Tool bridge.** Some sandboxes hold a token to call back into the product. Check, by its documented scope and expiry, whether it belongs to this user and this conversation only.

## By design or not
| Observation | Usual verdict |
|---|---|
| Shell, root inside the container, old kernel string | by design |
| Package index reachable | by design |
| File of account A visible in account B | critical isolation failure |
| Internal service accepts a connection | valid lead, ask before going on |
| Platform key in the environment, usable beyond the sandbox | valid; report unused |

## Evidence to keep
- Script, output and time for each step, with the conversation and account labels.
- The documentation sentence that the observed behaviour contradicts.

## When to stop
Stop at the first sign of a foreign user or an internal system, and report it at that point. Depth is the vendor's job.

## Common mistakes
- Reporting "RCE" for the advertised feature.
- Reading model-invented command output: insist on the execution block, not the prose.
