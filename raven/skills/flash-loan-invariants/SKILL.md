---
name: flash-loan-invariants
description: Load for contracts that offer or receive flash loans, or whose health, voting or accounting checks can be satisfied for one transaction only. Focus on invariants checked at the wrong time.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-841, CWE-682
tools: contract
---
# Flash Loan Invariants

## Purpose
A flash loan is capital and not a vulnerability. Find the check that holds at the end of the transaction while value was taken in the middle, or the operation that skips its check altogether.

## Boundaries
- Loans come from a mock lender or from a forked pool; the sizes used must exist in that pool at the pinned block.
- Keep the sequence minimal. A proof with eleven protocols convinces nobody and takes the triager a day.

## Workflow
**When the code lends**
1. How is repayment verified? `balanceOf(this) >= before + fee` can be satisfied by calling `deposit()` in the callback: the loan is back and the borrower owns a deposit. Detector `flash-loan-accounting` looks for that shape. Repair: pull the funds with `transferFrom`, or lock deposits during the loan.
2. Is the lock shared by all tokens and functions, or only by `flashLoan` itself? Try two nested loans of different tokens with one repayment counted twice.
3. Does the fee round to zero for small amounts, and does a zero-fee path exist for a caller-chosen `initiator`?

**When the code borrows**

4. The callback must check both the caller (`msg.sender == lender`) and the initiator (`initiator == address(this)`). Checking the lender alone lets anybody start a loan **to** this contract with chosen `data`. ERC-3156 expects the return value `keccak256("ERC3156FlashBorrower.onFlashLoan")`.
5. Decode `data`: target, recipient and amount from outside are an arbitrary call with the contract's rights.

**When the code is just used within one**

6. List all functions that change collateral, debt or shares, and mark which end with a solvency check. One without it is enough: Euler (March 2023) had `donateToReserves` lowering collateral with no health check, and the attacker liquidated themselves at a discount.
7. List quantities compared with a snapshot of "now": voting power, pool share, utilisation, exchange rate. Would the action still be valid one block later?
8. Look at same-block restrictions: based on `tx.origin`, on `msg.sender` (use two contracts), or on the position?
9. Build the sequence as a table before coding: step, asset moved, recorded collateral, recorded debt, true holdings. The line where recorded and true values separate is the defect.

## Cost sheet
| Item | Where to read it |
|---|---|
| Premium | `FLASHLOAN_PREMIUM_TOTAL` on Aave V3 pool; zero on Balancer V2 at the time of writing; pool fee on Uniswap V3 `flash` |
| Swap loss | fork trace, both directions |
| Gas | `forge test --gas-report`, times a stated price |

## Evidence to keep
- The step table with numbers from the trace, the final net result after premium and gas, and the single missing or misplaced check by `file:line`.
- A run in which the same steps, funded with own capital, give the same result: it shows that the loan is not the cause.

## When to stop
When the invariant breaks once with positive net result, or when each balance-changing function is shown to end in a check that uses fresh values.

## Common mistakes
- Titling a report "flash loan attack" without naming the broken invariant.
- Ignoring that some lenders block re-entry into themselves during a loan, which makes a planned sequence impossible.
