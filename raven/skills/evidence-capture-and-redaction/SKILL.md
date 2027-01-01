---
name: evidence-capture-and-redaction
description: Load when a finding works and proof must be collected. Says what to record per bug type, how to mask tokens and personal data without destroying the proof, and how to keep files verifiable.
pack: code-report
mode: offline
when: always
tools: verify
ops: reportkit.templates_redact_evidence, reportkit.redaction_check, reportkit.evidence_pack_preflight, reportkit.evidence_pack_build, reportkit.evidence_pack_verify, reportkit.exchange_render, importers.har_sanitize, analyzers.pii_scan, reqlab.hash_digest
---
# Evidence Capture and Redaction

## Purpose
Capture once, completely, while the bug is alive; then produce a shareable copy that proves the point and harms nobody if it leaks.

## Boundaries
- The first foreign record is the proof and the end of collection. Save it masked, keep no raw copy, and tell the operator that it was seen.
- No other people's names, mails, tokens or faces in a report, even if the program is private.
- Recordings show the test window only: no mail tab, no password manager, no other program's work.

## Workflow
1. Capture in this order: raw request, raw response with headers, time in UTC, account and role used, client address if the program asks for it, then pictures.
2. Collect what the class needs:

| Class | Minimum |
|---|---|
| Access control | A's own view, B's request for it, B's answer, and a refused control |
| Stored or reflected script | request that plants it, page source at the landing place, screenshot with origin visible |
| Blind callback | unique token, listener log line with time and source, the request that caused it |
| Race or logic | balance or count before, parallel requests, state after |
| Code review | commit hash, file and lines, harness with output |
| Smart contract | test file, fork block, command, asserted numbers |
| Exposure | address, first lines masked, size, whether a login was needed |

3. Mask by replacing, not by blurring. Keep shape and first characters: `eyJhbGci...[masked 212]`, `a***@example.com`, `INV-****17`. Use the same replacement for the same value everywhere, otherwise the triager cannot follow which id belongs to whom.
4. Run `importers.har_sanitize` on HAR files, `reportkit.templates_redact_evidence` on single exchanges, and `analyzers.pii_scan` on bodies. Then read the result yourself: the tools miss values inside encoded blobs, URLs, file names and images.
5. Crop pictures, and cover with solid rectangles in a flattened export. Text remains the primary proof, as it can be copied.
6. Steps must work without your session: put `<TOKEN_B>` where the triager inserts a token.
   For engine findings `raven-active verify --content scan.json --make --scope app.example.com --json capsules.json` writes replayable capsules without credentials and sends nothing. `--script poc/` in place of `--make` writes one Python and one curl script per finding that a triager can run without RAVEN; `--pack evidence/` writes a redacted ZIP. Read both before you attach them: addresses and bodies stand there as they were sent.
7. Before packing, `reportkit.evidence_pack_preflight`; then `reportkit.evidence_pack_build` creates manifest and hashes. Keep the original files read-only, apart from the redacted set, and delete them when the case closes or the program demands it.

## Evidence to keep
- `evidence/NN-short-name.txt`, numbered like the steps of the report.
- A note of each redaction: what kind of value was replaced, and why.
- SHA-256 of each file in the pack.

## When to stop
- A stranger could repeat the bug from the files alone.
- If proof would require downloading more private data, stop at the count or the field names that were already visible.

## Common mistakes
- Masking the very difference that proves the bug.
- Hiding a token in the picture but leaving it in the curl command.
- Uploading a recording to a public video site or a paste service.
- Starting the recording after the bug has been fixed.
