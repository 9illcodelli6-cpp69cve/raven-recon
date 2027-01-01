---
name: front-running-and-slippage
description: Load for swaps, liquidity changes, vault deposits, auctions, listings and first-come actions whose result depends on transaction order. Checks limits, deadlines, commit binding and who can sandwich.
pack: web3
mode: offline
when: file:solidity, file:vyper, file:rust, file:move
cwe: CWE-362, CWE-754
tools: contract
---
# Front-Running and Slippage

## Purpose
Find transactions whose sender cannot say "only under these conditions", and calculate what somebody who orders transactions around them takes. The static tool sees only `missing-slippage` and `missing-deadline`; the rest is reading.

## Boundaries
- Ordering is simulated by calling three actors one after another in a local test. No bundles, no mempool watching, no bots on any network.
- Say which chain is meant. A public mempool, a private order flow, and a first-come sequencer give very different likelihood.

## Workflow
1. List order-sensitive entries: swaps made for the user, swaps made **by the protocol** (harvest, buyback, liquidation), mint and redeem at a moving rate, pool creation, price-setting by the first caller, claims of a name or salt.
2. For each limit examine where its value comes from:

| Value | Meaning |
|---|---|
| `amountOutMin = 0` in contract code | nobody can protect the trade |
| Minimum computed on-chain from the same pool in the same transaction | equal to none: the quote is already moved |
| Minimum from an oracle less x% | loss limited to x%, check x and staleness |
| Passed by the user, applied to an intermediate token or before fees | wrong quantity protected |
| `deadline = block.timestamp` | always true, a held transaction may execute later; harm is bounded by the minimum out |
| `sqrtPriceLimitX96` set | swap may fill partly: where does the unspent input go? |

3. Protocol-owned trades are the strongest class, since a third party triggers them at a chosen moment: `harvest()` callable by all with no minimum means sandwich in one transaction with a flash loan, without any mempool at all.
4. Non-swap versions: vault deposit with a donation or `harvest` just before it; `redeem` ahead of a loss that will be booked in the next transaction; fee increase or listing edit just before a purchase (`buy(id)` without expected price or item hash); liquidity added at a manipulated ratio when `amount0Min` and `amount1Min` are zero.
5. Pool initialisation: if anyone can create or initialise the pair first at an absurd price, does the protocol's launch function continue with it or revert for good?
6. Copyable calls: a secret, a proof or a discovered answer with no binding to `msg.sender`; `CREATE2` salts that do not contain the caller; a cheap permit or nonce consumption that makes the original fail.
7. Model the sandwich with reserves x, y: victim input v, attacker input a before it. Output for the victim drops from `y*v/(x+v)` to `y'*v/(x+a+v)` with `y' = x*y/(x+a)`. Let the fuzzer look for the best `a`, and subtract both swap fees.
8. Consider the lawful defence already present: private relay by default in the front end, batch auction, commit-reveal, keepers only. A keeper role moves the risk from "anyone" to "anyone who watches the keeper".

## Evidence to keep
- Three-step test with victim result with and without the surrounding calls, pool depth, fee tier and attacker net.
- The function signature that leaves the user with no way to set a limit.

## When to stop
When one realistic trade size shows a net loss above the fees, or the best attacker size is unprofitable at the deployed depth.

## Common mistakes
- Reporting a user-supplied `minOut` of zero as the contract's fault.
- Ignoring that a 0.3% fee paid twice removes profit on small trades.
