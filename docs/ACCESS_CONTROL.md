# Access control with two accounts

`authz` replays what account A did, as your second account and without a session, and reports answers that hold A's data.
Use two accounts of your own that share nothing: no common team, workspace or invitation.

```bash
raven-active authz --scope app.example.com --requests a.har \
  -H 'Cookie: sid=ACCOUNT_A' --identity bob='Cookie: sid=ACCOUNT_B' --owner-ids 1001 --json authz.json
```

`a.har` is A's traffic: a HAR, Burp XML, curl commands or a URL list, or the `--seeds` file of the
[recording proxy](RECORDING_PROXY.md). `--owner-ids` names ids that belong to A. Without them an identical answer that nothing ties to A is listed
to check by hand, not reported.

## Giving RAVEN the second account

One of three ways per label. They work with every command that sends requests, on the command line; the app takes headers only.

```
--identity bob='Cookie: sid=...'          headers by hand
--identity-login bob=bob.json             login recipe, as for --login; signs in again when the session ends
--identity-file bob=bob-state.json        browser state (Playwright storageState JSON) or a HAR of that account
```

- Give each recipe its own environment variables (`${env:RAVEN_USER_B}`, `${env:RAVEN_PASSWORD_B}`), and use `"equals"` in its `check`, so that it is
  surely that account.
- From a file only cookies and session headers of hosts you named are read. An imported session cannot be renewed. Some browsers leave cookies
  out of a HAR unless you export it "with sensitive data". Local storage is not used: the tool names an entry that looks like a token, and you give the
  header.
- `graphql`, `stored` and `apitest` use the second account's headers for the first host you named and do not renew them.

## Reading the table

| Cell | Meaning |
|---|---|
| `exposed` | received A's data: a finding |
| `own-data` | answered with something else than A's data, normally its own |
| `denied` | a real refusal: the request was complete, with the account's own CSRF token where one is needed |
| `csrf-refused` | refused for the anti-CSRF token. The access check behind it is **not** tested; the warning lists the requests |
| `not-signed-in` | that account has no live session. Found out first, and said first |
| `session-ended` | the session ended before this request |
| `no-effect` | the write was accepted but A's object did not change (only with `--prove-writes`) |
| column `swap` | A asked for an object only the other account was given |
| column `nested` | ids of both accounts in one request |

A finding needs values that are A's: in both of A's answers, not in B's own answers, not in B's answer for a random id, and seen again in a repeat.
Whose an object is can also show from a list: A's own `/orders` names it, as a JSON entry or as a link in HTML, and B's does not. Lists that overlap prove nothing, nor does an
HTML link when any other answer named the object to B.
Public answers, empty lists, reduced profiles and objects that merely mention A are not findings.

An address that carries its own secret (a long random value, or a parameter such as `pin`, `sig` or `booking_code`) may be open without a session on purpose: cell `capability-url`, a note and no
finding. For a PIN or a signature RAVEN first sends one wrong value of the same shape and one request without it. When either is served, nobody checks the secret, and it is a finding.

## CSRF tokens

B's request carries B's own token, never A's: from B's cookie when the request repeats one (double submit), from
`--identity bob='X-CSRF-Token: ...'`, or read from a page as B (at most four reads on the same host). Single-use tokens are fetched again. To help, open the form while you
record. Tokens that only JavaScript computes are not found: give the header. A server that gives the same answer to a wrong token and to a foreign object
cannot be told apart; the cell is then `csrf-refused`.

## Objects nobody opened

Ids in JSON lists, links and `Location` headers are noted per account. What only A was given and your capture never opened is opened as A (at most 12
routes), then replayed. **No id is guessed or counted up.** Each finding says where its id came from.

For nested addresses such as `/projects/A/invoices/A1` that are refused to B, RAVEN also asks as B for A's invoice under B's own project, and for B's own
invoice under A's project, with a random child as control. Where no answer gave B such an id, one you name with `--other-ids` is used, the closest of the same shape.

## Writes, and proof that they took effect

By hand only. Auto never does this.

```bash
raven-active authz --scope app.example.com --requests a.har -H 'Cookie: sid=ACCOUNT_A' --identity-login bob=bob.json \
  --include-writes --allow state-changing --prove-writes --effect-field note
```

`--include-writes` replays captured POST, PUT and PATCH requests. DELETE, payments, messages, logins and log-outs are never replayed, nor are
forgotten-password, account-recovery, newsletter and subscribe requests, which send mail or lock somebody out. With `--prove-writes` B
writes a marker (`raven-1a2b3c4d`) into one free-text field of A's object, A reads it back, A writes the old text again and reads that back as well. Never into role, status, price,
address, e-mail or URL fields, whoever names them. JSON objects with a GET on the same address only. If the old text could not be put back, the first line
says `NOT RESTORED` with the field and the old text.

## Hidden `user_id`

```bash
raven-active params "https://app.example.com/orders" --scope app.example.com \
  -H 'Cookie: sid=ACCOUNT_A' --identity bob='Cookie: sid=ACCOUNT_B' --other-ids BOB_USER_ID
```

With a second account, names such as `user_id`, `account_id`, `tenant_id` or `X-User-Id` are also tried with that account's id. `params.identity_override` means: A's
answer held the other account's values, twice, not for a random id, and not for an anonymous caller. GET only, at most 40 requests. Without `--other-ids` the id comes
from the account's token or from an answer only it got.

## Limits

- Two accounts in one workspace may share objects by design, so fewer ids count as "only A's".
- A token inside a URL path cannot be removed from a replayed request.
- Roles and business rules stay manual. Look at every candidate once in the product.
