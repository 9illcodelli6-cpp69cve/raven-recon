---
name: randomness-and-block-values
description: Load when a contract picks winners, traits, order or timing from blockhash, prevrandao, timestamp, commit-reveal or a VRF. Shows who can predict, retry or withhold the result.
pack: web3
mode: offline
when: file:solidity, file:vyper, file:rust
cwe: CWE-338, CWE-330
tools: contract
ops: analyzers.solidity_lint_review
---
# Randomness and Block Values

## Purpose
Establish at which moment the outcome is fixed, who knows it at that moment, and who may still act. Any overlap between knowing and acting is the finding.

## Boundaries
- Prediction is shown on anvil with a helper contract. Do not enter a live raffle or game, even with your own money: a win taken with a known flaw is theft.
- Validator-level influence is an argument and not something to test.

## Workflow
1. Trace the seed. Sort the inputs:

| Input | Predictable by | Notes |
|---|---|---|
| `block.timestamp`, `number`, `coinbase`, `basefee`, `gaslimit` | any contract in the same block | hashing adds nothing |
| `block.prevrandao` | same-block contracts; known to all once the preceding block is out | a proposer can skip a slot to get another value; fixed at 1 on Arbitrum |
| `blockhash(block.number)` | everybody: it is zero | use of the current block is a plain bug |
| `blockhash(n)` older than 256 blocks | everybody: zero again | wait out the window, then settle with a known seed |
| Private state variable | anyone reading storage | `private` is visibility in source only |
| Nonce or counter | everybody | |

2. Same-transaction test: a contract computes the seed, and calls `play()` only when it wins, or calls and reverts if it lost. A code-size check does not stop calls made from a constructor, and `tx.origin == msg.sender` does not stop an EIP-7702 account, whose own address can run code.
3. Retry: is a settlement function callable later by the player? If the result depends on the block of settlement they wait for a good one. If the callback mints with `safeMint`, a receiver reverts on an unwanted trait and repeats.
4. Commit-reveal: is the commitment bound to sender and round? Small preimages can be searched. Does not revealing cost something? The last revealer knows the result before choosing. Look for a default winner after a timeout.
5. VRF integrations:
   - Bets and entries closed **before** the request, and not before the fulfilment.
   - `requestId` stored and matched; several requests in flight must not overwrite a single slot.
   - No re-request by the operator or user while one is pending.
   - `fulfillRandomWords` must not revert: Chainlink VRF does not call again, so the round stays stuck. Loops, pushes to winners, and a low `callbackGasLimit` are the usual causes.
   - Confirmations suited to the reorg depth of the chain.
6. Range reduction: `seed % n` bias is negligible for 256 bits; it is not for a `uint8` slice, where `% 200` doubles the chance of the first 56 numbers.
7. Distinct draws: several values from one seed need separate hashing with an index, otherwise traits correlate.
8. Time logic without randomness: auctions closing at `timestamp == end`, `block.number` used as a clock on chains with other block times; on Arbitrum it follows L1. Mainnet timestamps move in 12-second slots since the Merge, so "miners shift time by 15 s" is out of date.

## Evidence to keep
- The timeline: entry closes, seed fixed, seed visible, settlement, with block offsets.
- Win rate of the helper contract over a hundred local rounds against the nominal chance.

## When to stop
When the helper wins every time it plays, or a player can choose between two outcomes at will.

## Common mistakes
- Flagging `keccak256(block.timestamp, …)` used as an identifier.
- Recommending `prevrandao` as the repair for a game with large stakes.
