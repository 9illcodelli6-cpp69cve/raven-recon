---
name: oracle-staleness-and-decimals
description: Load when a contract reads Chainlink, Pyth or another push or pull feed. Checks freshness, zero and clamped answers, sequencer downtime, unit scaling, pair direction and what happens when the feed reverts.
pack: web3
mode: offline
when: file:solidity, file:vyper, file:rust
cwe: CWE-754, CWE-682
tools: contract
---
# Oracle Staleness and Decimals

## Purpose
The feed is honest here; the consumer may still misread it. Check whether an old, missing, clamped or wrongly scaled answer leads to a loan, a mint or a liquidation that should not happen.

## Boundaries
- Past rounds are public history and may be read for a pinned fork. Stale conditions are produced with `vm.warp` or `vm.mockCall`, not by waiting on or disturbing a real feed.
- Programs commonly list "missing staleness check" as known or low. Bring a reachable loss with real heartbeat and volatility numbers, or leave it as a note.

## Workflow
1. List each feed: address, pair, `decimals()`, heartbeat and deviation threshold from the provider's page, and the chain it lives on.
2. For `latestRoundData()` check in the code:
   - `answer > 0`. A cast of a negative `int256` to `uint256` gives a huge price.
   - `block.timestamp - updatedAt <= limit`, with a limit taken from **this** feed. One global 24 h limit is useless on a 1 h feed; a 1 h limit blocks a 24 h feed for most of the day.
   - `answeredInRound` is deprecated; its absence is not a defect.
3. Clamped feeds: some aggregators hold `minAnswer` and `maxAnswer`. In a crash the feed stays at the floor while the market goes lower, and collateral can be borrowed against at the floor price, as happened with LUNA in May 2022. Read the values from the aggregator behind the proxy; on many current feeds they are practically unlimited.
4. Rollups: an L2 sequencer uptime feed answers 0 for up and 1 for down. After a restart users need a grace period (3600 s is customary) counted from `startedAt` before liquidations resume. Check that the contract exists on the chain in question at all.
5. Scaling. USD pairs mostly have 8 decimals and ETH pairs 18, with exceptions, so a hard-coded `1e10` is a lead. Write the unit next to every term: `amount[tokenDec] * price[feedDec] / 10**(...)`.
6. Composition: `A/USD` divided by `B/USD`, a wrapped asset priced as its underlying (WBTC by BTC/USD, stETH by ETH/USD) ignoring a depeg, the inverse pair used the wrong way round.
7. Pull oracles: with Pyth compare `getPriceUnsafe` and `getPriceNoOlderThan`, negative `expo`, and whether `conf` is used. If the caller submits the update, they pick any valid signed price inside the accepted window: buy and sell in one transaction with two updates is the test to write.
8. Revert path: if the feed reverts, do repayments and withdrawals stop as well? A `try/catch` that falls back to an old price needs the same checks as the main path.

## Reading a hit
| Gap | Who gains | Usual weight |
|---|---|---|
| Wrong scale on a listed asset | first borrower | critical |
| Clamped floor, asset can crash | borrowers, leaving bad debt | medium to high |
| Stale for one heartbeat, asset stable | nobody measurable | low |
| No sequencer check on an L2 lender | liquidators after restart | medium |

## Evidence to keep
- Feed table with values at the pinned block, the consumer line, and the test that warps or mocks one field only.
- Loss figure as price gap times the size that caps allow.

## When to stop
When every feed in the table has been checked against steps 2 to 8, or as soon as a wrong scale gives a payout.

## Common mistakes
- Mocking an impossible answer such as zero for ETH/USD and calling it realistic.
- Reading decimals from the proxy on one chain and applying them to another deployment.
