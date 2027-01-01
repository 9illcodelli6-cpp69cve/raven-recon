---
name: liquidation-and-solvency
description: Load for lending, CDP, margin and perpetual protocols. Tests that unhealthy positions can always be closed, healthy ones cannot, and that bad debt is booked instead of left for the last lender.
pack: web3
mode: offline
when: file:solidity, file:vyper, file:rust, file:move
cwe: CWE-682, CWE-840
tools: contract
---
# Liquidation and Solvency

## Purpose
Check both directions of the most important switch in a credit protocol: positions that should be liquidated but cannot be, and positions that should be safe but are taken. Then see who bears the remainder.

## Boundaries
- Model borrowers are addresses you create. Do not search live positions for a target, and do not liquidate anybody to gather data.
- Parameter choices (a high loan-to-value) belong to governance. They turn into findings only when the code's own formula fails for values it accepts.

## Workflow
1. Write the health formula from the code and the one from the documentation side by side: weights, which price for debt and which for collateral, whether pending interest and funding are included. Functions that evaluate health before `accrue()` use yesterday's debt.
2. Algebra check. With collateral value C, debt D and bonus b, repaying r and seizing `r(1+b)` makes the position **worse** when `C/D < 1 + b`. So the liquidation threshold must satisfy `LT * (1 + b) < 1` with a margin for price moves; compute it for every listed market.
3. Ways a borrower blocks liquidation, one test each:
   - collateral or debt token that reverts for the recipient, or an NFT or ETH push to the borrower
   - a growing list of collaterals, positions or rewards that the function loops over
   - adding a worthless or paused asset whose price call reverts
   - front-running with a repayment of 1 wei, so that an exact `repayAmount` underflows
   - `nonReentrant` or pause flags that stop liquidation but not borrowing
4. Dust: is there a minimum debt? Positions whose bonus is below gas cost are never closed. Look at partial repayment that leaves such a position.
5. Overshoot: does `seize > collateral` revert, leaving an insolvent account untouched, or is it capped with the rest written off? Follow the remainder: insurance fund, socialised loss, or nowhere. "Nowhere" means the share price still claims full backing, and early withdrawers are paid by late ones.
6. Unfair liquidation: interest charged during a pause with immediate liquidation after it; a threshold change with no delay; a rounding that makes health equal to `1e18 - 1` directly after the maximum borrow. Maximum borrow and liquidation threshold need a gap.
7. Self-liquidation: can one actor borrow and liquidate from a second address at a profit, collecting bonus or a reserve subsidy? Run it with a small price step and with none.
8. Margin systems: mark against index price, funding applied in both open and close, realised profit paid out of a pool that is not checked, and order of settlement when one counterparty is already bankrupt.
9. Put the whole into an invariant test: `holdings + sum(debt) >= sum(claims)` after random borrow, price moves, accrual and liquidation (`foundry-invariant-testing`).

## Evidence to keep
- Market parameters used and the health value before, directly after borrowing, and at the liquidation attempt.
- The revert reason that blocks the close, or the bad debt figure nobody booked.

## When to stop
One position that stays open below the threshold, or one healthy position closed, each for a cause the borrower or a third party controls.

## Common mistakes
- Setting a price move of 90% in one block to produce bad debt that every lender would have.
- Confusing the borrow limit with the liquidation threshold in the calculation.
