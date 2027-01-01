---
name: saml-audience-recipient-replay
description: Load when a SAML login works for your account and you want to test the conditions around the signature. Covers audience, recipient, destination, time window, InResponseTo, replay and RelayState.
pack: identity
mode: guided
when: has:saml, param:samlresponse, param:relaystate, path:*saml*
cwe: CWE-294, CWE-345, CWE-601
checks: redirect.open
ops: analyzers.saml_inspect, reqlab.time_delta, analyzers.open_redirect_review
---
# SAML Audience, Recipient and Replay

## Purpose
Every message here has a valid, untouched signature. Test whether the service provider also reads the conditions: is this assertion for me, for this login, for now, and for the first time?

## Boundaries
- Genuine messages of the operator's own users. Two service providers or tenants are necessary for the audience test, both registered by the operator.
- Waiting replaces clock tricks.

## Workflow
1. Decode with `analyzers.saml_inspect`, giving `expected_audience`, `expected_destination` and `now`. Write out the values:

| Element | Should equal |
|---|---|
| `AudienceRestriction/Audience` | the service provider's entity id |
| `SubjectConfirmationData@Recipient` | this ACS URL |
| `Response@Destination` | this ACS URL |
| `NotOnOrAfter` | minutes from now |
| `InResponseTo` | the id of the request the browser just made |

2. **Replay.** Post the same response in a second browser profile, immediately, after five minutes and after `NotOnOrAfter`. The first shows missing id tracking, the last missing time checks.
3. **Audience.** From the operator's identity provider take the response made for service provider 1 and post it to provider 2 (another tenant, or another product of the company that trusts the same IdP). If accepted, any low-value app connected to a company's IdP can enter the valuable one. This is the row with the highest impact.
4. **Entity id per tenant.** If the vendor uses one entity id and one ACS for all customers, how does it choose the tenant? By issuer, by path, by `RelayState`, or by the e-mail domain? Post the response of own tenant 1 to the ACS of own tenant 2.
5. **InResponseTo.** A response without a preceding request (IdP-initiated) that is accepted means login CSRF. Many products allow it on purpose, so check the help pages, and report only with an effect.
6. **RelayState.** Use `https://raven-check.example/`, `//raven-check.example`, and `javascript:` after a good login. The engine's `redirect.open` checks GET parameters with that name; the POST variant is for the operator.
7. **Logout.** An unsigned `LogoutRequest` that ends the session of a named user is an annoyance at most.

## Reading the answers
| Accepted | Rating |
|---|---|
| other audience or tenant | high to critical |
| replay hours later | medium, needs a stolen response |
| replay within the window | low |
| no `InResponseTo` | informational without consequence |

## Evidence to keep
- The five values of the table for the accepted message, and the host that took it.
- Times in UTC with the distance to `NotOnOrAfter`.

## When to stop
When the cross-tenant test and one late replay are answered.

## Common mistakes
- Replaying in the profile that is logged in already, which always looks successful.
- Confusing a missing `Destination` check with a missing `Audience` check. Report what the message shows.
