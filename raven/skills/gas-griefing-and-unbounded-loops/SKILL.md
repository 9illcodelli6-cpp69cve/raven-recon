---
name: gas-griefing-and-unbounded-loops
description: Load when funds or core functions could become permanently unusable through growing arrays, failing recipients, insufficient forwarded gas or oversized return data. Separates permanent freezes from paid nuisance.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-834, CWE-703, CWE-400
tools: contract
ops: analyzers.solidity_lint_review
---
# Gas Griefing and Unbounded Loops

## Purpose
Show a **permanent or attacker-priced** loss of function: user funds which cannot leave, a liquidation which cannot run, a queue which cannot advance. Anything that costs the attacker more than it costs others is an observation.

## Boundaries
- Read the program rules first. Many exclude denial of service, and the operator normally skips that class; go on only if the rules accept "temporary or permanent freezing of funds" or the operator says so.
- Bloat is created in a local EVM. Sending thousands of transactions to fill an array on any shared network is exactly the harm described.

## Workflow
1. Loops: `unbounded-loop` hits plus hand search for arrays that only grow. For each: who appends, at what cost per element, is there a removal, does the loop run in a function that others need?
2. Measure instead of estimating:
```solidity
for (uint i; i < n; ++i) { hoax(address(uint160(i + 1e6)), 1); q.join{value: 1}(); }
uint g = gasleft(); q.distribute(); emit log_uint(g - gasleft());
```
Run for n = 100 and 200, take the slope, and compute the n at which the block gas limit of the **target chain** is passed. Since Fusaka (EIP-7825) a single mainnet transaction is also limited to 16,777,216 gas, which lowers that n. Attack price = n times the cost to append.
3. Push payments: one recipient that reverts, is block-listed by the token, or is a contract with no `receive`, stops everybody in the same loop. Detector `push-payment`. A pull pattern or `try/catch` with a credit is the answer.
4. Forwarded gas. A call gets at most 63/64 of what is left. If a relayer picks the gas and the outer code ignores an inner failure, the inner action fails "out of gas" while the nonce is consumed and the relayer is paid. Look for `try` or `call` with no check such as `gasleft() * 63 / 64 >= requested` **immediately** before it.
5. Return bomb: `(bool ok, bytes memory ret) = user.call{gas: g}("")` copies all returned data, so the caller pays for the memory a second time, often from the 1/64 it kept back. Leaving the slot empty, `(bool ok, )`, does not help: the copy can still be made, so check the trace. Look for `excessivelySafeCall` or assembly with a zero output size as the repair.
6. Cheap blockers without loops: exact-balance conditions broken by 1 wei (`strict-balance`), a front-run that consumes an id, minimum-size rules that leave an unclosable remainder, `uint` counters that hit a cap through zero-amount actions.
7. Exit check: for the blocked state, is there any function (admin rescue, skip, per-user withdraw) that resolves it? If yes, state who must act and how long the freeze lasts.

## Rating
| State | Weight |
|---|---|
| Withdrawals dead for all, no rescue, cheap to cause | high or critical |
| Dead until an admin acts | medium |
| Attacker pays for each minute | low |
| Only the caller's own batch fails | none |

## Evidence to keep
- Two gas measurements, slope, resulting n, cost for the attacker in the native coin at a stated gas price, and the chain's limit with its source.

## When to stop
When slope and price are known. It is not necessary to run the loop up to the real limit.

## Common mistakes
- Flagging loops over admin-maintained lists of ten items.
- Forgetting pagination functions which already solve the problem.
