---
name: zk-rollup-circuit-and-verifier-review
description: Load for zero-knowledge circuits (Circom, Halo2, Noir, gnark, Cairo), zkVM guests and the Solidity contracts that verify proofs or settle a rollup. Finds missing constraints and unbound public inputs.
pack: web3
mode: offline
when: file:solidity+path:*verifier*, file:rust+path:*circuit*, file:go+path:*circuit*, path:*.circom, path:*.nr
cwe: CWE-345, CWE-347, CWE-20
tools: contract
---
# ZK Circuit and Verifier Review

## Purpose
A circuit fault lets a prover establish something false; a contract fault lets a true proof count for the wrong thing. The second is more frequent and quicker to check, so begin with the contract.

## Boundaries
- False witnesses are generated and verified locally. Submitting a forged proof to a deployed rollup or mixer moves other people's funds.
- Setup files may be large and proprietary; take only what the program publishes.

## Workflow
**Contract side**
1. Write the statement: which public inputs exist, in what order, and which contract variable fixes each. Anything the prover supplies with no comparison is a free choice: old state root, batch data hash, chain id, recipient, fee, verifier version.
2. Field range. On BN254 each input must be below r = 21888242871839275222246405745257275088548364400416034343698204186575808495617. If the contract stores `nullifier` unreduced and the verifier reduces it, `n` and `n + r` are two entries for one note: double spend.
3. Hashes squeezed into the field: 256 bits cut to 253 consistently on both sides?
4. Nullifier saved before the transfer; proof bytes never used as the unique key, because Groth16 proofs can be re-randomised by anyone.
5. Verification key: owner can replace it; is an IC entry the zero point (that input is then not bound at all)? Does `gamma2` equal `delta2`? That is the sign of a phase 2 without contribution, for which anybody can forge proofs.
6. Settlement: data availability tied to the proof (blob versioned hash and point evaluation), L1-to-L2 messages included in the statement, forced exit possible if the operator stops, and the delay on a verifier upgrade against the exit time.

**Circuit side**

7. Separate assignment from constraint. Look for:

| Language | Assigned without constraint |
|---|---|
| Circom | `<--`, `-->`, `var` used for a hint |
| Halo2 | `assign_advice` with no gate or selector off; missing `copy_advice` or equality |
| Noir | result of an `unconstrained fn` |
| gnark | `api.Compiler().NewHint` |
| Cairo | hints, `felt252` used as integer |
| zkVM guest | data read from host input and trusted; `unconstrained!` blocks |

8. Typical missing constraints: a selector not forced to 0 or 1; `LessThan(n)` fed with values never range-checked to n bits; `Num2Bits(254)` on BN254, which has two decompositions for small numbers; quotient and remainder without `r < d`; inverse of zero; array index out of range giving 0.
9. Prove it by altering the witness: honest input, change one intermediate value, recompute what depends on it, and run the local prover and verifier. Accepted means under-constrained. Static help: circomspect for Circom.
10. Fiat-Shamir in own verifiers: all public inputs and earlier commitments go into the transcript. Omission of public inputs is the weakness published as Frozen Heart in 2022.
11. zkVM: is the program identifier (image id or verification key hash) a constant in the contract, and does the guest commit to every value that the contract believes?

## Evidence to keep
- The statement table with the unbound cell; or two witnesses with the same public input and different secret meaning.
- Tool versions, curve, and verification output for both.

## When to stop
One false statement accepted by the original verifier code in the local setup.

## Common mistakes
- Treating over-constrained circuits as thefts: they only reject honest proofs.
- Judging a generated verifier contract while the wrapper around it was never opened.
