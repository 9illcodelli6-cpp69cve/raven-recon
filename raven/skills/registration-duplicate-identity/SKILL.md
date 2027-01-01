---
name: registration-duplicate-identity
description: Load when accounts are keyed by e-mail, username or handle and two spellings might collapse into one. Tests case, Unicode, whitespace, plus tags and length limits between registration, login and reset.
pack: identity
mode: guided
when: path:*register*, path:*signup*, has:email-flow+has:form, param:username
cwe: CWE-178, CWE-176, CWE-289
checks: massassign.reflected
ops: reqlab.idn_inspect, analyzers.unicode_normalization_review
---
# Registration and Duplicate Identity

## Purpose
Find a pair of identifiers that one component treats as different (registration allows it) and another as equal (login, reset, permission lookup). In that gap a second account can receive the first one's reset mail, sessions or rights.

## Boundaries
- The account to collide with is your own account B. Never pick `admin`, a staff handle or a name seen on the site.
- Keep it to roughly a dozen registrations and tell the operator, because each one leaves a record behind.

## Workflow
1. Register B with a simple identifier, for example `ravenb@your-domain`, and store a marker in the profile.
2. Work through the variants. For each one note: accepted or refused, what the profile then shows, and which account answers at login.

| Variant | Example | Typical cause |
|---|---|---|
| Case | `RavenB@your-domain` | binary unique index, lower-cased lookup |
| Surrounding space, tab, NUL as `%00` | `ravenb@your-domain%20` | trim after the uniqueness check |
| Compatibility characters | fullwidth `ｒavenb`, `ﬁ` ligature, Kelvin sign U+212A | NFKC or case folding after the check |
| Dotless i U+0131 | own name `raveni` typed as `ravenı` | upper-casing maps both to `RAVENI` |
| IDN domain | `xn--` form against Unicode form | one side stored, other side mailed |
| Plus tag and dots | `ravenb+1@` | provider rule, a real collision only if the app strips it |
| Over-long value | name padded to the column size plus text | silent truncation in the database |

3. For every accepted variant ask for a password reset with the *variant* and watch where the mail goes. The dangerous case: found as B, mailed to the address as typed. With Unicode this was the root of a known GitHub reset issue, so look at domain and local part separately.
4. Check all comparisons, not only login: invitation matching, mentions, ownership transfer, allow-lists by address.
5. Delete the variants if the product offers it.

`reqlab.idn_inspect` shows what a host turns into; use `run_command` with Python's `unicodedata` for NFKC and `casefold()` results before you send anything.

## Evidence to keep
- Both identifiers as code points, not as pictures, since they can look the same.
- The account id returned at login for each of the two.

## When to stop
When one variant reads or resets B. If no variant is accepted at registration, half an hour of more exotic characters will not help.

## Common mistakes
- Reporting that `+1` allows many accounts. That is how mail works, unless a one-per-person benefit is bypassed and the program cares.
- Testing only in the browser, whose e-mail field converts IDN domains before sending.
