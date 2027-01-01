---
name: merkle-proof-and-tree-checks
description: Load for airdrops, allow lists, claim contracts and any code that verifies Merkle proofs or builds trees. Checks leaf encoding, second preimage, index binding, multiproofs, duplicates and claim bookkeeping.
pack: web3
mode: offline
when: file:solidity, file:rust, file:go, file:vyper
cwe: CWE-345, CWE-354
tools: contract
---
# Merkle Proof and Tree Checks

## Purpose
Test whether the tree admits a leaf its builder never placed there, and whether an honest leaf can be used more than once or by another person.

## Boundaries
- Published claim lists contain real addresses and amounts. Use the format, replace the entries with invented ones, and do not claim for anybody.
- Root setters are usually trusted. The question is what an outsider can do with a correct root.

## Workflow
1. Obtain the leaf preimage from contract and generator script. Compare them: order, types, `abi.encode` against `abi.encodePacked`, hashed once or twice.
2. **Second preimage.** An inner node is the hash of 64 bytes. If a leaf is the single hash of exactly 64 bytes which the claimant controls (two `uint256`, or `bytes32` plus `uint256`), the children of an inner node can be presented as a leaf, with a proof one step shorter. Leaves of 52 bytes (`address`, `uint256` packed) do not fit; double hashing or a domain byte removes the problem. Calculate whether the numbers inside the two hashes would pass the remaining checks: an amount made of 32 random bytes exceeds every balance and simply reverts, unless the amount is capped or unused.
3. **Packed ambiguity.** `abi.encodePacked` with two dynamic values makes ("ab","c") equal to ("a","bc"). Fixed-width fields are safe.
4. **Position.** Sorted-pair hashing proves membership and no position. If the code relies on an index (tick, queue number, token id), check that the index is inside the leaf or that the path bits come from it and that `index < 2**depth`.
5. **Length.** An empty proof makes `root == leaf`: what if the root is unset or the tree has one entry? A fixed-depth tree must enforce the proof length.
6. **Multiproofs.** OpenZeppelin releases 4.7.0 to 4.9.1 could accept arbitrary leaves if the tree had a node of value zero at depth 1 (CVE-2023-34459). Check that proof and flag lengths are tied to the leaf count, and that all leaves are consumed.
7. **Padding.** Builders that duplicate the last node on odd levels produce one root for two different lists, the Bitcoin CVE-2012-2459 pattern. Zero padding needs the contract to refuse the zero leaf.
8. **Claim state.** Keyed by what?

| Key | Trap |
|---|---|
| address | two rewards for one person: second is lost; or a new root resets nothing |
| leaf hash | the same person listed twice in different roots claims twice if amounts are meant as cumulative |
| index bitmap | index not in the leaf, so the caller chooses it |
| cumulative amount | pays `total - claimed`; check a decreasing total |

9. Is the recipient bound? `claim(proof, amount, to)` with the leaf lacking `to` must check `msg.sender`. Otherwise someone copies the calldata from the mempool.
10. Root rotation: pending root, dispute time, and claims made between rotation and snapshot.

## Evidence to keep
- The exact leaf bytes, tree size, and a generated mini tree of four entries that reproduces the acceptance of a fifth.
- Result of `verify` for the honest leaf, the forged leaf and the honest leaf used again.

## When to stop
One accepted foreign leaf or one double claim on a tree you generated. If step 2 yields only useless amounts, close it with the reasoning.

## Common mistakes
- Declaring a second-preimage hole without checking the byte length of the leaf.
- Ignoring off-chain generators, where duplicate rows or checksum-case differences cause most real losses.
