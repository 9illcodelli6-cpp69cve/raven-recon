---
name: mail-dns-spoofing-review
description: Load when the program accepts mail-spoofing reports, or a mail-sending domain is in scope, to read SPF, DKIM and DMARC together and say whether a forged From address would really pass.
pack: recon
mode: guided
when: has:email-flow
cwe: CWE-290
ops: analyzers.dns_mail_analyze, analyzers.dns_mail_posture, importers.eml_import
---
# Mail DNS Spoofing Review

## Purpose
Answer one question per domain: if somebody forges `From: billing@example.com`, what do the published records tell a receiver to do? SPF alone never answers it, because SPF checks the envelope sender and the reader sees the header.

## Boundaries
- Read the program's exclusions first. "Missing SPF/DKIM/DMARC" is on most of them, and such a report costs reputation.
- Send no forged mail to employees, customers or support. A demonstration, if the program wants one, goes from your own server to your own mailbox and is the operator's to send.

## Workflow
1. Ask the operator for the records, since the sandbox has no DNS: full output (not `+short`, which hides empty answers) of `dig TXT example.com`, `dig TXT _dmarc.example.com`, `dig MX example.com`, and the same for subdomains that send mail.
2. `toolkit_run("analyzers.dns_mail_analyze", {"domain": "example.com", "text": ...})`, then `analyzers.dns_mail_posture` for the summary.
3. Find the DKIM selectors in real mail. A message the operator received from the company contains `DKIM-Signature: ... d=...; s=selector`. `importers.eml_import` reads the saved file. Selectors cannot be listed from DNS.
4. Work out alignment. DMARC passes when SPF *or* DKIM passes **and** its domain matches the From domain (`aspf`, `adkim`: relaxed accepts a subdomain, strict does not).
5. Check inheritance: a subdomain without its own record uses the organisational domain's `sp`, and `p` when `sp` is absent; `np`, if present, covers names that do not exist. `p=reject; sp=none` leaves every subdomain open.
6. Look for the side door: an SPF `include` of a shared mailing platform lets that platform's other customers pass SPF for the envelope, but DMARC still fails unless alignment holds.

## Reading the records
| Record | Meaning |
|---|---|
| `p=none` | monitor only: a forged mail is delivered as the receiver sees fit |
| `p=quarantine; pct=10` | one mail in ten under RFC 7489. RFC 9989 (May 2026) dropped `pct` and has `t=y` for testing, so receivers differ |
| `p=reject`, SPF `~all` | fine: soft fail is normal beside an enforcing DMARC policy |
| SPF `+all`, or a huge `ip4` range | any host passes SPF; alignment passes too |
| more than 10 DNS lookups in SPF | permanent error for every sender not matched before the limit is reached; their mail depends on DKIM |
| two SPF records on one name | permanent error as well |
| no MX, SPF `-all`, DMARC reject | a correctly parked domain |

## Evidence to keep
- Full `dig` output with date, for the domain, `_dmarc` and each selector.
- For a demonstration: the `Authentication-Results` header of the mail in your own mailbox.

## When to stop
Stop after the posture is clear. Without acceptance in the policy, write it in the work log and move on.

## Common mistakes
- Reporting `~all` as a weakness next to `p=reject`.
- Testing delivery only to one mailbox provider and calling the result general: receivers apply local rules.
- Reviewing the marketing domain and missing the one that sends password resets.
