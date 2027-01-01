---
name: erc4626-share-inflation
description: Load for ERC-4626 vaults, lending cTokens and any contract that mints shares from assets times supply over holdings. Covers first-depositor inflation, donations and rounding direction with numbers.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-682, CWE-1339
tools: contract
---
# ERC-4626 Share Inflation

## Purpose
Decide whether someone can move assets-per-share without minting shares, and whether the rounding that follows takes money from the next depositor. End with a profit figure, not with "no virtual shares".

## Boundaries
- The attack targets another user's deposit. It is shown with two test actors in Foundry, never by waiting for a real first depositor.
- A fresh deployment that is in scope but still empty is a live opportunity for others. Report quickly and do not publish the state.

## Workflow
1. Write down the real formulas for `deposit`, `mint`, `withdraw`, `redeem` and the source of `totalAssets()`. If it reads `asset.balanceOf(address(this))`, direct donation works. If it is internal accounting, look for other ways up: `harvest`, a strategy balance, repaid bad debt, a reward in the same asset.
2. Rounding must favour the vault: `deposit` and `redeem` round down, `mint` and `withdraw` round up. A `withdraw` that rounds shares down can burn zero shares for a small amount; repeat cost against gain decides whether it counts.
3. Work the classic case with an empty vault and a victim deposit V:
   - Attacker mints 1 share for 1 wei, donates V. Victim receives `V * 1 / (V + 1) = 0` shares.
   - If zero shares revert, donate V/2 instead: the victim gets 1 share, holdings are 1.5 V for 2 shares, and each is worth 0.75 V. The attacker spent 0.5 V and gains 0.25 V.
4. Evaluate the defence with numbers:

| Defence | Remaining risk |
|---|---|
| OpenZeppelin 4.9 and later virtual shares, offset 0 | attacker loses money; victim can still be griefed |
| Offset of 3 or more | griefing costs about 1000 times the damage |
| Dead shares minted at first deposit | holds while the amount is large relative to the token's unit |
| Caller passes `minShares` | only if the router or front end sets it |
| Internal balance, no donation path | check `skim` and loss booking |

5. Test the emptied state too: after all users leave, can supply return to 0 or to a few wei while assets remain? Several Compound V2 forks with an empty market were drained that way: tiny supply, large donation, borrowing against the inflated share, then `redeemUnderlying` taking the donation back for too few shares.
6. Share price as collateral: if a lending market values the share by `convertToAssets`, a donation lifts borrowing power in one transaction even in a full vault.
7. Fuzz it: for random deposits, donations and exits, `previewRedeem(previewDeposit(x)) <= x`, and no actor ends with more than they put in plus booked yield.

## Evidence to keep
- Formula lines, the four rounding directions, and decimals of asset and share.
- Table of attacker spend, victim loss and attacker gain at two sizes of V, from the test log.

## When to stop
If profit is negative at every size and griefing costs more than it destroys, record the numbers and close it. One profitable sequence is enough otherwise.

## Common mistakes
- Reporting the pattern on a vault whose deployer seeds it in the same transaction.
- Forgetting 6-decimal assets: an offset of 0 with USDC leaves less precision than the 18-decimal example shows.
- Checking standard compliance (`maxDeposit`, previews) and presenting a deviation as theft.
