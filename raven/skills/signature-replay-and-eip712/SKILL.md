---
name: signature-replay-and-eip712
description: Load when a contract verifies off-chain signatures (ecrecover, ECDSA.recover, isValidSignature, typed data). Checks what the digest binds, replay across nonce, chain, contract and account, and signer checks.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-294, CWE-347
tools: contract
ops: analyzers.solidity_lint_review, analyzers.evm_abi_selector
---
# Signature Replay and EIP-712

## Purpose
A signature is valid for everything its digest does not exclude. Write down what the signer believes they approve, compare it with the signed fields, and execute one use the signer never agreed to.

## Boundaries
- Sign with `vm.sign` and keys from `makeAddrAndKey`. Never collect signatures of real users from calldata or order books to replay them, even on a fork presented as live evidence: generate your own.
- Cross-chain replay is shown with two local chain ids (`vm.chainId`), not by broadcasting twice.

## Workflow
1. Locate verification: `ecrecover`, `ECDSA.recover`, `tryRecover`, `SignatureChecker`, `isValidSignature`, `verify(`. Follow the digest back to where it is built; helper libraries hide it.
2. Fill the binding table for each message type:

| Must be bound | If missing |
|---|---|
| Nonce or used-digest flag, written **before** external calls | same order twice |
| `chainId`, recomputed if it differs from the cached value | replay on a fork or sister deployment |
| `verifyingContract` | replay on the next version or a clone |
| Every parameter that the function acts on: recipient, amount, token, fee, deadline, minimum out | caller swaps the unbound one |
| Action type, by distinct type hash | a "cancel" accepted as an "approve" |
| The smart account itself in ERC-1271 validation | one owner, two wallets, same signature (ERC-7739 describes the repair) |

3. Check EIP-712 construction: type string spelled exactly as the struct, nested types appended in alphabetical order, `bytes` and `string` as `keccak256`, arrays hashed over the concatenated element encodings. An error here usually makes wallets and the contract disagree; the security case is a field left out.
4. Recovery: `ecrecover` returns `address(0)` for an invalid signature. Compare against an unset signer mapping or an unassigned role, which is also zero.
5. Malleability: (r, n-s, flipped v) is a second valid signature. It matters only if uniqueness is keyed by signature bytes rather than digest or nonce. OpenZeppelin before 4.7.3 also accepted the 64-byte compact form from the `bytes` overload, which broke the same kind of bookkeeping (CVE-2022-35961).
6. Thresholds: for m-of-n loops look for duplicate signers, `m = 0` with an empty array, and a length taken from calldata. Strictly ascending signer order is the usual cure.
7. ERC-1271: the magic value is `0x1626ba7e`. Is the returned word compared fully, and is a call to an address without code treated as failure? Under EIP-7702 an EOA may have code, so branches on `code.length` can change meaning for the same user.
8. Nonces: unordered bitmaps need `word` and `bit` taken from the full value; sequential ones must be consumed when an inner call fails too, or the failed order waits for a better moment.

## Evidence to keep
- The digest preimage field by field, next to the function's parameters.
- A test with one signature and two effects, showing the second succeed, and the failing twin after the missing field is added.

## When to stop
One unintended execution per message type. Do not enumerate every chain the project is deployed on; name two.

## Common mistakes
- Reporting the absence of a deadline alone.
- Treating a cached domain separator as a fault when the code already falls back on `block.chainid`.
- Missing signatures verified by an off-chain backend that applies different rules from the contract.
