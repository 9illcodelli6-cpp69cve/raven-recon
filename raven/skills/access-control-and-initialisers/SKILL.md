---
name: access-control-and-initialisers
description: Load to check who may call privileged Solidity functions, how roles are granted and lost, and whether initialize functions can be run by a stranger or twice.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-862, CWE-863, CWE-665
tools: contract
ops: analyzers.solidity_lint_review, analyzers.evm_abi_review
---
# Access Control and Initialisers

## Purpose
Prove for every privileged effect that only the intended party can cause it: at deployment, after role changes, and through each alternative path that reaches the same write.

## Boundaries
- Never call an unprotected initialiser or setter on a live contract "to confirm". Taking ownership is the damage. Read the storage slot, then show the call on a local fork.
- Programs normally treat "a trusted admin can misbehave" as accepted. Report that class only when the documentation promises a limit (cap, delay, no access to user funds) and the code lacks it.
- If a live contract is found uninitialised and holds funds, tell the operator at once so that it goes out through the program's urgent channel.

## Workflow
1. From `raven-active contract` take the `roles` and `write_matrix` tables. The detectors to read first are `missing-access-control`, `inconsistent-guard`, `ineffective-modifier`, `unprotected-initializer` and `implementation-not-locked`.
2. Follow each protected variable, not each protected function. If `fee` is guarded in `setFee` but also written by `sync`, `migrate`, `multicall` or an inherited function, the weakest writer decides.
3. Test the check itself: `msg.sender` against `tx.origin`, `||` where `&&` was meant, a mapping default of `false` or `0` that satisfies the comparison, `hasRole(role, account)` with a caller-supplied `account`, a modifier whose body returns instead of reverting.
4. Role administration: in OpenZeppelin `AccessControl` a role without `_setRoleAdmin` is administered by `DEFAULT_ADMIN_ROLE`, whose value is `0x00`. Look for custom roles that equal zero by mistake, for a role that can grant itself wider rights, and for a deployer who keeps admin after the handover script.
5. Meta-transaction context: if `_msgSender()` is ERC-2771 aware, every guard must use it consistently. Combined with a delegatecall `multicall`, the trailing 20 bytes can be chosen by the caller, so any sender can be imitated (disclosed in December 2023; fixed in later OpenZeppelin 4.9 and 5.0 patch releases).
6. Initialisers: is deployment and `initialize` one transaction? Is `_disableInitializers()` in the implementation constructor? Does `reinitializer(n)` carry an access check as well, or may anybody run version 2 after the upgrade? Are parents' `__X_init` all called, each once?
7. Write the proof as a stranger:
```solidity
vm.prank(makeAddr("stranger"));
target.initialize(attacker);      // expected: revert InvalidInitialization
assertEq(target.owner(), attacker);
```

## Judging severity
| Result for a stranger | Level |
|---|---|
| Moves or freezes user funds, upgrades code | critical |
| Changes fee, oracle or limit inside a capped range | medium to high, by the cap |
| Front-runs `initialize` in a deploy script, redeploy possible | low unless funds or approvals already exist |
| Initialises a bare implementation with no delegatecall or asset | informational |

## Evidence to keep
- Every writer of the variable with its guard, as a small table.
- The passing test from an unprivileged address, and storage reads with block number for the deployed state.

## When to stop
After one unauthorised effect per root cause. Ten setters behind the same broken modifier are one report with ten lines.

## Common mistakes
- Flagging `initialize` although the factory calls it atomically.
- Reading only the functions in the file at hand: a public function inherited from a base is exposed in the same way.
- Ignoring `renounceOwnership` where a later function needs the owner to release funds.
