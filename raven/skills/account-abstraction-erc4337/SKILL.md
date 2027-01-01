---
name: account-abstraction-erc4337
description: Load for ERC-4337 smart accounts, factories, paymasters, session keys and EIP-7702 delegates. Checks validation rules, gas and fee binding, paymaster losses, counterfactual addresses and replay.
pack: web3
mode: offline
when: file:solidity
cwe: CWE-347, CWE-862, CWE-294
tools: contract
ops: analyzers.evm_abi_surface
---
# Account Abstraction (ERC-4337 and EIP-7702)

## Purpose
An account contract replaces the protocol's signature check with its own code. Verify that nothing reaches execution without the intended approval, and that a paymaster cannot be made to pay for what it did not agree to.

## Boundaries
- Use a local EntryPoint and call `handleOps` yourself. Do not send operations to a public bundler or spend a sponsor's deposit: real money is charged even for a failing operation.
- The reference EntryPoint is a separate program. Note its version, since behaviour differs: v0.6 `0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789`, v0.7 `0x0000000071727De22E5E9d8BAf0edAc6f37da032`; v0.8 and later have addresses of their own.

## Workflow
**Account**
1. `validateUserOp`: caller must be the EntryPoint; the signature covers `userOpHash` (it includes EntryPoint address and chain id); wrong signatures **return** 1 rather than revert. The return word packs, from the low end, authoriser (20 bytes), `validUntil` (6), `validAfter` (6): look for a swapped order or a `bool` cast that drops the times.
2. `execute`, `executeBatch`, `installModule`, upgrade functions: reachable only by EntryPoint, self or owner? A module or fallback handler that can call `execute` has the owner's power.
3. Separate paths: `isValidSignature` (ERC-1271) must bind the account address, or a signature for one wallet serves each wallet of the same owner. Check also that session keys are limited there, and not only in `validateUserOp`.
4. Session and plug-in limits: selector and target checked on the **inner** call; batch and `delegatecall` modes included; spending caps counted across nonce keys (the nonce is a 192-bit key plus 64-bit sequence, so several channels run in parallel).
5. Parameters next to the signature: some accounts sign a custom digest which omits gas fields or `paymasterAndData`. A bundler can then raise the fees and drain the balance.

**Factory**

6. The counterfactual address must commit to owner and configuration. If the salt is free, a stranger deploys the account with other settings at an address already funded. An existing account should be returned, not reverted on.
7. Key rotation and chains: replaying the original `initCode` on a new chain creates the account with its **first** owner, although that key was replaced elsewhere.

**Paymaster**

8. The sponsor's signature has to cover sender, nonce, call data, every gas limit, validity window, chain and paymaster address. Uncovered gas fields turn a small grant into a large one.
9. Token paymasters that collect in `postOp`: the user can revoke the allowance or empty the balance during execution. In v0.6 a reverting `postOp` undoes the operation and is called again; in v0.7 the operation is undone, and the paymaster still pays. Charging up front and refunding is safe.
10. Price used for the charge: stale or manipulable, see `oracle-staleness-and-decimals`.

**EIP-7702**

11. A delegate's initialiser must be authorised by the EOA itself, otherwise the first caller initialises it. Storage from an earlier delegate remains. An authorisation with chain id 0 is valid on all chains.

## Evidence to keep
- The operation struct, the computed hash, which fields changed after signing, and EntryPoint events from the local run.
- For paymasters: deposit before and after, and attacker cost.

## When to stop
One call executed without approval, or one paymaster loss that is repeatable and costs the attacker less than the sponsor.

## Common mistakes
- Testing `validateUserOp` in isolation without the EntryPoint's nonce handling.
- Reporting bundler simulation rules (ERC-7562) as contract bugs.
