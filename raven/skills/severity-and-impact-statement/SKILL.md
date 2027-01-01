---
name: severity-and-impact-statement
description: Load when a confirmed finding needs a severity, a CVSS vector and two or three impact sentences that hold up in triage. Rates what was shown, names conditions openly and avoids both inflation and modesty.
pack: code-report
mode: offline
when: always
ops: reportkit.cvss_suggest, reportkit.cvss_score, reportkit.cvss_explain, reportkit.poc_impact, reportkit.cwe_map, reportkit.vrt_map
---
# Severity and Impact Statement

## Purpose
Say what the bug is worth in a way the program can check line by line. The number follows from the demonstrated effect and the conditions, and the text explains both.

## Boundaries
- Only effects seen in your evidence are stated as facts. Anything further is one sentence beginning with "This could also ..." and the missing condition.
- Counting affected users by enumerating real records is not allowed; use published numbers, id format or your own test objects.
- No reward expectation in the text.

## Workflow
1. Read how the program rates: own table, CVSS version, Bugcrowd VRT, or money at risk for contracts. Its table beats your calculation.
2. Fill the sentence: "An attacker who is [role] can [verb] [object] of [whom] by [action], without [thing that victims would notice]". If a slot is empty, the proof is not finished.
3. Set the vector with a reason for each letter:

| Metric | Ask | Frequent error |
|---|---|---|
| AV | over the internet? | Local chosen because a browser is used |
| AC | does success depend on something the attacker cannot arrange? | High because the exploit is "clever" |
| PR | which account, can anybody register one? | None, although login is needed |
| UI | must someone else click or open? | forgotten on XSS and CSRF |
| S | does the effect cross into another security authority? | Changed on every bug |
| C, I, A | all data of the component, or some? | High for a single harmless field |

4. Score it with `reportkit.cvss_score`. Anchors for a sanity check in version 3.1:
   - any user reads all users' private records: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`, 6.5
   - reflected XSS: `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`, 6.1
   - code execution without login: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, 9.8
5. Add business weight beside the score, since CVSS does not know it: kind of data, money movement, tenant boundary, regulatory data, number of affected installations.
6. State what limits the bug: feature flag, plan, guessable or unguessable id, short window. Triage finds it anyway, and naming it makes the rest believable.
7. Map the class through `reportkit.cwe_map` and, for Bugcrowd, `reportkit.vrt_map`.
8. Test the result by reading only the impact text to somebody outside the topic (or asking the operator): can they tell who loses what?

## Evidence to keep
- The vector, the reason per metric and the evidence file supporting C, I and A.
- The program's severity table as of the submission date.

## When to stop
- One vector, at most one alternative with the condition that would justify it.
- If the honest result is informational, tell the operator before the report is written.

## Common mistakes
- Rating the class ("SSRF is critical") when only a DNS lookup was shown.
- Reading "anyone can register" as PR:N; the account is still a privilege, mention open registration in text.
- Describing mass account takeover after showing the change of a display name.
- Arguing with worst-case chains that were never tried; build them first with `bug-chain-construction`.
