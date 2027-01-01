---
name: ldap-injection
description: Load when a login, people search or group lookup is backed by a directory such as Active Directory or OpenLDAP. Covers filter and DN contexts, narrowing conditions, wildcard signs and the empty-password bind.
pack: injection
mode: auto
when: param:uid, param:cn, param:samaccountname, param:*group*+has:login, path:*/directory*, path:*/people*, path:*/ldap*
cwe: CWE-90
checks: ldapi.error, ldapi.boolean
ops: analyzers.ldap_injection_surface, analyzers.error_leak
---
# LDAP Injection

## Purpose
Directory filters are built in prefix notation, `(&(uid=VALUE)(active=TRUE))`, so neither quotes nor SQL conditions do anything. Here the meaningful characters are `*`, `(`, `)`, `\` and NUL. Use this playbook to find out whether they survive, and what that lets a caller learn or bypass.

## Boundaries
- Never send `*` alone or `(objectClass=*)` as the only condition to a live directory. It asks for every person and may run into the size limit for the whole site.
- Keep your own account name in front, so that each filter still resolves to you.
- Failed binds count towards account lockout. Two wrong attempts on your own account, then pause.

## Workflow
1. Recognise the back end: `sAMAccountName`, `DC=`, `CN=`, messages with `LdapErr: DSID-`, a "domain" selector at the login, single sign-on for intranet tools.
2. Rank the captured inputs with `toolkit_run("analyzers.ldap_injection_surface", ...)`.
3. `active_scan(urls, checks=["ldapi.error", "ldapi.boolean"])` on GET inputs that return results. The first needs a filter error that the escaped twin does not cause, the second compares `alic\65` with `alic\66` and the two conditions of step 5. A value that selects nothing shows it no difference, so failed logins stay with the manual steps.
4. Syntax test on a search field: `jsmith(` against `jsmith\28`. The first breaks an unescaped filter, the second is the legal escape for the same character.
5. Narrowing pair inside an `&` filter, with your own name:
   - `jsmith)(objectClass=person` keeps the result
   - `jsmith)(objectClass=zq81` empties it
6. Wildcard: compare `jsmi*` with `jsmith`. In a search box partial matching is normal; in a login, a token check or a "does this name exist" call it is not.
7. At a login, test the *empty* password once with your own user. Many servers treat a bind with a name and no password as an anonymous success (RFC 4513, unauthenticated bind), and a careless application takes that as authentication.
8. DN context: when the value builds `uid=VALUE,ou=people,dc=...`, a comma or `+` matters instead. `jsmith,ou=zq81` changes the answer from "wrong password" to "invalid DN" or "no such object".

## Reading the answers
| Text | Meaning |
|---|---|
| `Bad search filter` (-7) | client library refused the filter, unescaped input |
| `InvalidSearchFilterException`, `Unbalanced parenthesis` | Java JNDI, same conclusion |
| `The (...) search filter is invalid` | .NET DirectoryServices |
| `data 52e` in an Active Directory error | normal wrong password |
| `data 525` | user not found: an enumeration leak of its own |
| `Size limit exceeded` | your pattern matched far too much, stop |

## Evidence to keep
- Broken and escaped request, and the narrowing pair with result counts.
- For the empty password: the response that shows your own account signed in, session masked.
- Filter shape as you reconstructed it.

## When to stop
The pair behaves as predicted twice, or the empty password signs you in. Reading attributes letter by letter (`(mail=a*`) follows from the pair; explain it without doing it.

## Common mistakes
- Testing with SQL payloads and reporting "not injectable".
- Expecting comments: LDAP filters have none. Some servers ignore text after the first complete filter, others refuse it.
- Taking a documented wildcard search in an address book for a flaw.
- Blaming injection when the application merely strips parentheses, as the unchanged result then proves nothing.
