---
name: bridge-proof-verification
description: Load for bridges and light clients that accept inclusion proofs, block headers, validator signatures or output roots. Checks what a proof establishes, trust anchors, quorum maths, encoding and finality.
pack: web3
mode: offline
when: file:solidity, file:rust, file:go
cwe: CWE-345, CWE-347, CWE-20
tools: contract
---
# Bridge Proof Verification

## Purpose
Rebuild the sentence a proof is supposed to establish ("event E was emitted by contract C in final block B of chain X") and find the word that is never checked.

## Boundaries
- Forged proofs go to your own local verifier. Submitting one to a live bridge contract, in the expectation that it fails, is an attempted theft if it does not.
- Bridge findings are often worth more than the program's maximum, and leak fast. Keep drafts local and hand them to the operator only.

## Workflow
1. Write the chain of trust from left to right: signer set or sync committee, header, state or receipt root, trie proof, value, decoded fields, action. Annotate each arrow with the code line that enforces it.
2. Trust anchor. Which root is accepted, and who can add one? Test the default: an unset mapping entry, `bytes32(0)`, or an unproven message that equals "proven with root zero". Nomad fell in August 2022 when `0x00` was marked as an acceptable root during an upgrade.
3. Quorum: weight, not count, for weighted sets; no signer twice; strictly more than two thirds where that is the assumption; the set taken from the correct epoch; set updates verified by the **old** set; `threshold = 0` before initialisation. For Ethereum's light client: 512 members, participation bits counted, domain and fork version right, finalised header used and not only the attested one.
4. Trie proofs:
   - The key must come from the verifier (`keccak256(key)` for secure tries, `rlp(txIndex)` for receipts) and not from the prover.
   - Path consumed entirely at the leaf; leaf, extension and branch nodes told apart; nodes shorter than 32 bytes are embedded and not hashed.
   - Exclusion proofs treated separately: an empty value is not zero by accident.
   - Typed receipts (EIP-2718) carry a prefix byte before the RLP.
5. Event decoding: emitter address compared, `topics[0]` compared, topic count, receipt status 1, log index part of the replay key. Without the emitter check anyone deploys a contract that emits a fitting `Deposit`.
6. Replay key: a function of (source chain, transaction or message id, log index) in one canonical encoding. Two encodings of an integer, extra RLP bytes, or a trailing path element let a single deposit pass twice.
7. Finality: number of confirmations, reorg of a source already paid, dispute window against the time of finalisation. In an OP-style withdrawal, can a proof made against a later rejected output root still be finalised?
8. Zero-value shapes: deposit of `address(0)` as token handled as native, amount from `msg.value` in one branch and from calldata in another. Qubit (January 2022) credited a deposit whose token call reached an address without code.
9. Differential check: run the verifier and a reference client over mutated proofs (bit flips, truncated nodes, swapped siblings). Every input accepted by the verifier and refused by the reference is a lead.

## Evidence to keep
- The chain of trust with its broken arrow.
- The forged or reused proof as a test fixture, and the local balance it released.
- Which deployed version contains the line, by block number.

## When to stop
When a single false statement is accepted locally. Do not calculate which live vault could be emptied beyond reading its public balance.

## Common mistakes
- Fuzzing only random bytes, which die at the first hash and never test the decoder.
- Mistaking an admin-set root for a proof problem: name the trust model first.
