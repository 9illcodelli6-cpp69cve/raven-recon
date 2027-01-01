---
name: double-spend-and-balance-race
description: Load when value moves between balances, such as wallet transfers, withdrawals, store credit, points or quota. Checks invariants under parallel use with tiny or test amounts of your own.
pack: access-logic
mode: guided
when: path:*withdraw*, path:*transfer*, path:*wallet*, path:*payout*, path:*balance*, has:payment+param:amount
cwe: CWE-362, CWE-682
tools: race, h2race
ops: reqlab.json_get, analyzers.race_conditions_review
---
# Balances Under Concurrency

## Purpose
Money has an invariant: what goes out cannot exceed what came in. Choose the invariant first, then design the two smallest requests that could break it. The result is a ledger that does not add up.

## Boundaries
- Written permission in the program rules, a sandbox or a test network comes first. Without one, stop after the analysis and ask.
- Funds stay between your own accounts inside the product. No withdrawal to a bank, card or chain address.
- Smallest unit that the product accepts. If the test creates a surplus, leave it untouched and report it the same day.

## Workflow
1. Fix the ledger: balances of A and B, pending amounts, holds, transaction list. Save as JSON and note the sum S.
2. State what must hold: `A + B + fees = S`, no balance below zero, each debit paired with exactly one credit.
3. Select the operation pair:

| Pair | Invariant at risk |
|---|---|
| transfer and transfer, each of the full balance | no overdraft |
| transfer and purchase from the same credit | two services, two locks |
| withdrawal request and cancellation | refund without debit |
| refund and chargeback, or refund twice | refunded amount at most the paid amount |
| convert points to credit, twice | points used once |
| A to B and B to A at once | deadlock handling, lost update |
| transfer to yourself | debit and credit written on the same row |

4. Sequential control first: with a balance of 1.00 send two transfers of 1.00 one after the other. The second must fail. This also shows the refusal text.
5. The operator restores the balance and runs the pair with the `race` tool, or `h2race` where the server speaks HTTP/2, `--count 3`. For two different endpoints join them with a `###+` line in the same file and give the balance page as `--check`: `raven-active race --request groups.txt --check https://app.example.com/wallet --scope app.example.com --allow state-changing`.
6. Wait for settlement. Queued systems show a correct balance first and correct it later, or the reverse. Read the ledger again after a minute and after an hour.
7. Single-request variants belong to the same review: a negative amount, an amount with more decimals than the currency, source equal to destination, and a fee that pushes the balance below zero.

## Reading the answers
| Ledger | Verdict |
|---|---|
| sum larger than S after settlement | proven creation of value |
| balance negative, sum equal to S | overdraft: credit without permission, still a finding |
| two debits, one credit | loss for the user, a finding for integrity |
| duplicate in the list, balance right | display error |

## Evidence to keep
- The ledger before, after and after settlement, and the calculation in three lines.
- Transaction ids of both sides, so that the company can reverse them.
- Exact times of the parallel requests.

## When to stop
One broken invariant, once. No second run "to be sure" when value was created. Inform the operator immediately, with the amount and the accounts involved.

## Common mistakes
- Reading the balance from a cached header widget.
- Taking a successful answer for a booked transaction.
- Racing with a balance large enough to cover all copies: every transfer is then legitimate.
