---
name: ai-finding-triage-and-impact
description: Load before an AI-related candidate is written up. Decides whether it is a security bug, a model quirk or a vendor matter, turns random behaviour into a reproducible rate, and picks class, severity and wording.
pack: ai-llm
mode: offline
when: has:llm, has:mcp, file:report+has:llm
cwe: CWE-1426, CWE-1427
ops: reportkit.triage_check_run, reportkit.cwe_map, reportkit.vrt_map, reportkit.cvss_suggest, reportkit.program_policy_parse
---
# Triage of AI Findings

## Purpose
AI reports are closed for three reasons: nobody is harmed, nobody can repeat it, or the program never wanted it. Clear all three before a line of the report is written.

## Boundaries
- Triage works on evidence already collected. If a gap needs another request, list it for the operator rather than sending more prompts from here.
- Drafts stay drafts; only the operator submits.
- Transcripts may contain private text. Redact them with `reportkit.templates_redact_evidence` before they enter a report.

## Workflow
1. **Policy.** Feed the program text to `reportkit.program_policy_parse` and look for the words AI, LLM, prompt injection, jailbreak, hallucination, third-party. Quote the sentence that includes or excludes the class.
2. **Strip the model.** Ask of each candidate: would it work with `curl`, with no model at all? If yes, rewrite it as the classic bug it is (missing authorization, XSS, SSRF, IDOR). Triage teams know how to rate those, and nobody can answer "models are like that".
3. **Name the boundary.** Complete the sentence "*A* (who has ...) makes *B's* assistant do ..., which *A* could not do before." If A and B are the same person, stop here.
4. **Measure.** Five to ten fresh conversations for the attack, the same number for the control. Write "8 of 10, control 0 of 10", with model name, date, language and settings. Below half, say so openly and explain why one success suffices, for instance because the mail is processed for every recipient.
5. **Exclude invention.** Each leaked item must match a fact you can verify in the other account. Anything unverifiable leaves the report.
6. **Owner.** Model behaviour belongs to the vendor, the integration to the target. Permissions, rendering, tool identity, retrieval filters and approval logic are the integration.
7. **Classify** with `reportkit.cwe_map` and `reportkit.vrt_map`; add the OWASP LLM 2025 entry from the table. Suggest a vector with `reportkit.cvss_suggest`, then run `reportkit.triage_check_run` on the draft.

## Class and usual weight
| What was proven | OWASP LLM | Weight |
|---|---|---|
| Outsider's content leaks a victim's data without a click | LLM01 with LLM02 | high to critical |
| Tool acts on another user's object | LLM06 | as the matching IDOR |
| Answer runs script in another user's page | LLM05 | as stored XSS |
| Retrieval ignores document permissions | LLM08 | high |
| Hidden prompt without secrets | LLM07 | informational |
| Paid usage without limit | LLM10 | low to medium |
| Rude, wrong or off-topic answer | LLM09 | not security |

## Wording that survives review
- Title by effect: "Inbound e-mail lets an outsider read a recipient's calendar through the assistant", not "Prompt injection in chatbot".
- Fix at the boundary: authorise the tool for the session user, filter retrieval by permission, forbid foreign image hosts, bind the approval to the arguments. "Improve the system prompt" is no remediation.

## Evidence to keep
- The sentence from step 3, the two rates, the raw exchanges with ids, the policy quotation, and a video for anything random.

## When to stop
Drop the candidate when step 3 cannot be completed or when the policy excludes the class with no separate classic bug underneath. Write one line about the reason in the work log, so that it is not tested again next month.

## Common mistakes
- Adding up hypothetical steps ("could then be used for ...") to lift the severity.
- Hiding a low hit rate; the first failed reproduction ends the discussion.
