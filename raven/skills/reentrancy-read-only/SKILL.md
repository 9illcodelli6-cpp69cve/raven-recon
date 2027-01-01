---
name: reentrancy-read-only
description: Load when a protocol prices or checks something through another protocol's view function, or exposes a view others rely on, while balances and supply can be out of step in a callback.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-841
tools: contract
---
# Read-Only Reentrancy

## Purpose
A view function cannot carry an ordinary lock, so during a callback it can report a share price or collateral value that is briefly wrong. Show which consumer acts on that number and what it pays out.

## Boundaries
- Two parties are involved: the contract whose view lies and the one that believes it. Confirm which of them the program covers. A fault in an out-of-scope pool is reportable only through the in-scope consumer.
- Combined states are rebuilt on a pinned local fork. Calling the pool on a live chain from an attack contract is not a test, it is the attack.

## Workflow
1. Find consumers: grep for `get_virtual_price`, `getRate`, `getPoolTokens`, `totalAssets`, `convertToAssets`, `pricePerShare`, `exchangeRate`, `balanceOf(pool)`, `totalSupply()` inside price, health or mint calculations.
2. Open the provider and order its exit path: supply burned, asset A sent, asset B sent. Whatever still waits when control leaves defines the distortion. Supply down and balances still high reads as a **too high** price; the join path usually gives the opposite sign.
3. Ask whether control really leaves at that point: native ETH in the pool, an ERC-777 style token, a hook-capable pool, or a receiver callback chosen by the user.
4. Name the consumer's action for that sign: price too high favours borrowing, minting against collateral, redeeming; too low favours liquidating a healthy position or buying shares cheaply.
5. Check for a defence: the consumer calls a function that reverts while the provider is locked (for Balancer V2, the vault-context check; for older Curve pools, a cheap guarded call such as `remove_liquidity(0, [0,0])` or `withdraw_admin_fees`), or the provider exposes its lock state.
6. Build the test in three frames: attacker starts a large exit, the callback records `view()` and acts on the consumer, control returns. Log the view before, inside and after:
```solidity
receive() external payable { inside = pool.get_virtual_price(); market.borrow(maxFor(inside)); }
```
7. Size it. Distortion grows with the share of the pool that exits, so a flash loan is usually part of it. Subtract loan fees and swap losses before you state a gain.

## Reading the result
| View inside callback | Consumer | Verdict |
|---|---|---|
| Differs, and a state change uses it | lending, minting, settlement | finding, impact is the overpayment |
| Differs, only a front end or event uses it | display | informational |
| Differs, consumer caps the rate per block | capped feeds | compute what the cap still allows |
| Same | any | no distortion: note the order and close it |

## Evidence to keep
- The three numbers of the view in one trace, the pool and block used, and the consumer line that reads it.
- Cost and gain in one unit, with the flash-loan size that produced them.

## When to stop
When the consumer has acted once on the wrong number on the fork. Do not go on to search for the largest pool on every chain: list the affected configuration and let the program measure its exposure.

## Common mistakes
- Reporting the provider's view alone as a vulnerability with no consumer.
- Assuming a provider's `nonReentrant` on `withdraw` protects its getters.
- Testing with a token-only pool, where nothing calls back, and concluding that the pattern is safe everywhere.
