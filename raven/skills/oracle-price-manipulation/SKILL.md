---
name: oracle-price-manipulation
description: Load when a contract derives a price, exchange rate or collateral value from AMM reserves, pool balances, a TWAP or an LP token. Shows whether the number can be moved and at what cost.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-807, CWE-682
tools: contract
ops: analyzers.solidity_lint_review
---
# Oracle Price Manipulation

## Purpose
Compare two amounts: what it costs to move the price the protocol reads, and what the protocol pays for the moved price. Only when the second is larger is there an economic finding.

## Boundaries
- Every swap that moves a price happens on a local fork with dealt balances. Moving a real pool, even on a testnet other people use, is market manipulation and not a proof.
- The external exchange is usually out of scope. The defect to report is the in-scope contract that trusts it.

## Workflow
1. Trace each price from use back to source. Grep `getReserves`, `slot0`, `sqrtPriceX96`, `observe`, `consult`, `get_dy`, `getAmountsOut`, `quoteExactInput`, `balanceOf(pair)`, `totalSupply`. The tool's `spot-price` detector marks the direct ones; prices hidden behind an adapter need the call graph.
2. Classify the source:

| Source | Can one transaction move it? |
|---|---|
| Reserves, `slot0`, `balanceOf(pool)`, `quote*` | yes, with flash liquidity |
| TWAP of a deep pair over 30 min or more | no; several blocks of capital at risk |
| TWAP of a thin pair, or V3 `observationCardinality` of 1 | often: the window collapses or history is missing |
| LP token as `(r0*p0 + r1*p1)/supply` with good p0, p1 | yes, skewed reserves raise the sum; the fair form is `2*sqrt(r0*r1*p0*p1)/supply` |
| Vault share through `totalAssets` | by donation, see `erc4626-share-inflation` |
| Last trade or order-book mid | yes where the taker can also be the maker |

3. Find the action that pays: borrow, mint, redeem, liquidate, settle, rebalance, or a swap the contract does itself at that price.
4. Calculate before coding. For a constant-product pool with reserves x and y, adding `a` of x multiplies the price of y by `(1 + a/x)^2`. The round trip costs roughly the swap fee on both legs when you can trade back in the same transaction; over a TWAP you also risk arbitrage against you in each block.
5. Read the defence honestly: deviation band against a second source, maximum price change per block, borrow caps, same-block lock. Work out the gain that is still possible inside the band.
6. TWAP code details: `tickCumulativesDelta / period` must round towards negative infinity for negative ticks; squaring `sqrtPriceX96` overflows `uint256` above 2^128 unless `mulDiv` is used; token order decides inversion.
7. Fork test in this order: `createSelectFork(url, block)`, `deal` or flash source, swap in, protocol action, swap back, repay, `assertGt(profit, 0)`. Log pool depth and fee tier.

## Evidence to keep
- The chain from the payout line to the pool call, with each adapter.
- Cost, gain and remaining bad debt at the pinned block, and a second run at half the capital to show how the result scales.

## When to stop
Close the lead when the cheapest path costs more than the largest payout that caps allow, and keep the calculation. If it pays once, stop at the first size that shows a clear margin.

## Common mistakes
- Using a pool on the fork that the deployed configuration does not read.
- Claiming that a TWAP is unsafe without giving window, liquidity and cost.
- Forgetting that `slot0` used only for a slippage hint supplied by the caller harms nobody but that caller.
