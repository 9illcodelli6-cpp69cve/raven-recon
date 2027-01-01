# Race conditions

`race` asks: does sending requests at the same moment give a result that sending them one by one cannot give? It holds back the last byte of each
request and releases them together (HTTP/1.1). `h2race` takes the same file and options and completes everything in one packet over HTTP/2; one
group then goes to one origin.

**Both write.** Use your own account and things without value, and read the program's rules on concurrency. Nothing is sent without `--allow state-changing`.

## One limited action, several unused values

The best case. `coupons.txt` holds equivalent requests separated by `###` lines, each with its own unused coupon or account:

```
POST /cart/coupon HTTP/1.1
Host: shop.example.com
Cookie: session=TEST_ACCOUNT

code=AAA
###
POST /cart/coupon HTTP/1.1
Host: shop.example.com
Cookie: session=TEST_ACCOUNT

code=BBB
```

```bash
raven-active race --scope shop.example.com --allow state-changing --request coupons.txt
```

The first request is the one-by-one control, each further one serves one parallel round. Two values give `firm`, three `confirmed`.

## Only one unused value

```bash
raven-active race --scope shop.example.com --allow state-changing --request coupon.txt --limit 1
```

`--limit` says how many may succeed (1 = single use). The race goes first, while the value is unused; three single copies after it must all be refused.
Without `--limit` the race still goes first, but the result is only `inconclusive`, with what was seen.

## Different requests together

```
POST /cart/coupon HTTP/1.1
Host: shop.example.com
Cookie: session=TEST_ACCOUNT_1

code=AAA
###+
POST /checkout HTTP/1.1
Host: shop.example.com
Cookie: session=TEST_ACCOUNT_1

###
(the same two requests with unused data or another test account, and so on)
```

```bash
raven-active race --scope shop.example.com --allow state-changing --request groups.txt --check https://shop.example.com/api/me/orders
```

`###+` joins requests to one group (2 to 6 members, one copy each), `###` starts the next group. One group is sent in file order, one in reverse order, then
whole groups are released together, and at the end the first order is repeated. `--check` is a page (GET) that shows your own state. It is read before and after
each group, and the *change* is compared, so new order ids and clocks do not count. `race.multi_endpoint` is reported only when a round ends as no order of single
requests does.

| Groups in the file | What you get |
|---|---|
| 1 or 2 | nothing is sent, unless `--limit N` (at most N members may succeed) or `--reusable` (the same requests work again and again) |
| 3 | one round, no repeated control: `tentative` at most |
| 4 | one round and the repeated control: `firm` with `--check`, `tentative` without |
| 5 or more | two rounds: `confirmed` with `--check`, `firm` without |

With three or more members there are more orders than forward and reverse. The ones that were not tried are named, and the finding stays `tentative` until they are.

## http or https

A raw request does not name its scheme. It is taken from `Origin` or `Referer`, from another URL with the same host and port in the file, or from port 80 or 443;
a loopback address is http. Otherwise https. `--scheme http` or `--scheme https` decides.

## Races on a login or a one-time code

RAVEN sends no more than 2 refused logins per account. A race with wrong codes on your own account needs a higher limit:

```bash
raven-active race --scope app.example.com --allow state-changing --request verify.txt --count 5 --login-attempts 20
```

## Limits

- One release moment per round: no delays between members are tried, so a race that needs an offset is not found.
- If the state page does not show the effect, the tool says so and compares the answers only.
- Look at the real state (balance, order list, redemptions) before you report. An idempotent server may repeat its success message.
- Default: 10 copies, 2 rounds. At most 30 copies and 5 rounds.
