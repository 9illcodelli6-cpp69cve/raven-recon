---
name: reentrancy-classic-and-cross-function
description: Load when a contract hands over control (ETH send, token hook, callback, user-supplied address) before its state is final. Covers same-function, cross-function and cross-contract reentrancy with a Foundry proof.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-841
tools: contract
ops: analyzers.solidity_lint_review
---
# Reentrancy, Classic and Cross-Function

## Purpose
Find the moment where outside code runs while this contract's books are wrong, and name the function that profits from that moment. The second half matters more: a late write with nobody able to use it is a style note.

## Boundaries
- Attacker contracts run in a Foundry test or on a private anvil instance, never against a deployed address, testnets included.
- Drain only what shows the multiplier (two nested entries are enough); a loop that empties the vault adds no information.

## Workflow
1. Collect control transfers. Direct: `.call{value:}`, `safeTransferETH`, ERC-777 and ERC-721/1155 receiver hooks, flash-loan and swap callbacks, `permit` or `transferFrom` on a token the caller chose, `try` on a user address. Indirect: an oracle, strategy or reward contract that itself pays out.
2. At each one write the **dirty set**: variables read before the call and written after it, including values cached in memory such as `uint bal = balances[u]`.
3. For every variable in the set list all readers and writers from the write matrix. Ask for each: reachable now, by this caller, with a lock held or not?
4. Judge the guard. `nonReentrant` protects only functions that carry it on the same contract storage. Look for an unguarded sibling (`transfer` on a share token is the usual one), a second contract with its own lock, and a guard applied to an internal helper after the call.
5. Check the lock itself: a proxy where `_status` was never initialised still works in OpenZeppelin's version, but hand-written locks often compare against the wrong default. Vyper 0.2.15, 0.2.16 and 0.3.0 gave each `@nonreentrant("key")` function its own slot, so cross-function locks did nothing (CVE-2023-39363). Transient-storage locks need to be cleared by the end of the call, or a batched transaction blocks itself.
6. Prove it with an attacker whose `receive()` or hook re-enters once:
```solidity
receive() external payable { if (!entered) { entered = true; vault.withdraw(dep); } }
function test_reenter() public {
  uint256 before = address(atk).balance; atk.run{value: 1 ether}();
  assertGt(address(atk).balance, before + 1 ether);
}
```
7. Repeat the test with the suspected fix (write first, or guard both functions). It must now fail; that shows the cause and not only the effect.

## Shapes worth recognising
| Shape | Typical victim |
|---|---|
| `burn` after pay-out | classic withdraw |
| Shares transferable while `withdraw` is paying | cross-function, same position used twice |
| Collateral released before debt is reduced | lending market, several contracts |
| `safeMint` before the supply cap or `claimed` flag | NFT drops, see `token-hooks-erc777-721-1155` |
| Deposit from within a flash loan | loan "repaid" as own balance, see `flash-loan-invariants` |

## Evidence to keep
- `file:line` of the call, of the late write, and of the function that reads the stale value.
- `forge test -vvvv` trace showing the nested frame, with balances before and after, and the patched run.

## When to stop
One profitable or state-corrupting nested entry is the finding. If the only re-entry reverts in every branch you tried, write down the guard that stops it and move on.

## Common mistakes
- Dismissing a call because 2300 gas is forwarded: that covers `transfer` and `send` only, and gas costs have changed before.
- Calling an ERC-20 safe without asking which tokens governance or a factory may list.
- Reporting a tool hit where the callee is an immutable, hook-free contract of the same team.
