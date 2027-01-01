---
name: permit-and-approval-flows
description: Load when contracts take allowances, EIP-2612 or DAI-style permits, or Permit2 signatures, especially routers, zaps and vault wrappers that move tokens from an address given as a parameter.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-862, CWE-345
tools: contract
ops: analyzers.solidity_lint_surface, analyzers.evm_abi_review
---
# Permit and Approval Flows

## Purpose
Standing allowances are the largest asset many periphery contracts hold. Check whether anyone but the owner can spend them, redirect them, or use a permit as if it had proved identity.

## Boundaries
- Do not query which real users have open approvals in order to list victims. Impact is shown with two invented users on a fork; the total exposure is for the program to compute.
- If live allowances are spendable by anybody, notify the operator immediately and add nothing further: this class is exploited within hours once it is known.

## Workflow
1. List each `transferFrom(x, …)` and its Permit2 equivalents. For every `x` that is not `msg.sender`, state what proves consent. Detector `arbitrary-from` gives the direct cases.
2. Look at routers for **user-chosen call targets**. A contract that holds allowances and can execute `target.call(data)` will gladly call `token.transferFrom(victim, attacker, …)`. Load `delegatecall-and-arbitrary-call` for filters.
3. Permit as false proof: `token.permit(owner, address(this), …)` followed by `transferFrom(owner, address(this), …)` with shares minted to `msg.sender`. Two ways in:
   - `owner` has an old allowance, and the permit failure is swallowed by `try/catch`.
   - the token has no `permit`, but its fallback accepts any call. WETH9 does that; the call "succeeds" and verifies nothing.
4. Permit grief: anybody may submit the permit from the mempool first, and the bundled call then reverts on a used nonce. The robust form tries the permit, then checks the allowance. Alone this is low; it is higher where the action has a deadline, such as a repayment before liquidation.
5. DAI differs: `permit(holder, spender, nonce, expiry, allowed, v, r, s)`, all-or-nothing. Generic code with EIP-2612 encoding reverts or, after a fallback, goes on silently.
6. Permit2 (`0x000000000022D473030F116dDEE9F6B43aC78BA3` on most chains):
   - `SignatureTransfer` binds the **spender** and token, while the destination is picked by the spender contract. Check that recipient and order parameters are either under a `witness` or taken from the signer.
   - `requestedAmount` may be lower than permitted; who keeps the difference in the protocol's accounting?
   - `AllowanceTransfer` has an expiry and a `uint160` amount. Look for casts.
7. Left-over allowances: infinite approval given to an upgradeable or replaceable strategy, not revoked on replacement; `approve` of a user-chosen spender from a contract that also stores funds.
8. Share tokens: allowance reduced in `redeem(shares, receiver, owner)` whenever `msg.sender != owner`? And by shares, not by assets?

## Weighing the result
| Attacker needs | Level |
|---|---|
| Nothing; victim approved the contract once | critical |
| Victim's fresh signature for another purpose | high |
| Mempool access, effect is a failed transaction | low |
| Governance replaces the strategy with a hostile one | usually not accepted |

## Evidence to keep
- The statement that consumes the allowance with the origin of each argument.
- Test: Alice approves, Mallory calls, Alice's balance falls. Show that Mallory signed nothing on behalf of Alice.

## When to stop
After one unauthorised spend, proven once. State which entry points share the same helper and leave it there.

## Common mistakes
- Calling the classic ERC-20 `approve` race a vulnerability of the reviewed project.
- Testing with a token that has a real `permit`, and so never seeing the fallback case.
