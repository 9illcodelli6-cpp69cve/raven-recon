---
name: reward-accounting
description: Load for staking, farming, gauge and fee-sharing contracts with a reward-per-share index. Tests late joiners, missed checkpoints, zero supply, shared tokens, precision and reward-rate resets.
pack: web3
mode: offline
when: file:solidity, file:vyper, file:rust, file:move
cwe: CWE-682, CWE-841
tools: contract
---
# Reward Accounting

## Purpose
Every index-based distributor obeys one rule: settle a user with their **old** balance before the balance changes. Search each path that breaks the rule, and the edge cases where the index itself goes wrong.

## Boundaries
- Time travel belongs on a local node (`vm.warp`, `vm.roll`). Staking real funds for a week is unnecessary.
- State the loss in reward units taken from other stakers, not in annual percentages.

## Workflow
1. Identify the model: `accRewardPerShare` with `rewardDebt` (MasterChef type), `rewardPerTokenStored` with `userRewardPerTokenPaid` (Synthetix type), epoch or vote-escrow snapshots, or a rebasing balance.
2. List each writer of stake balances: `stake`, `withdraw`, `exit`, `emergencyWithdraw`, `transfer` of a receipt token, `mint` for referrals, migration, slashing, boost changes. Beside each note the checkpoint call and the balance it used. One missing checkpoint gives the newcomer rewards since the beginning: `earned = balance * (index - 0)`.
3. Test these sequences, two users each:

| Sequence | Expected | Fault if |
|---|---|---|
| B stakes one second before the distribution, exits after | tiny share | B receives a full period's share |
| A stakes, transfers receipts to B, both claim | one reward | two rewards |
| Supply goes to 0 for a day, then A stakes 1 wei | day's reward kept or returned | A takes everything, or it is locked for good |
| Stake token equals reward token | stake untouched | reward paid from others' deposits |
| `emergencyWithdraw`, stake again | starts at zero | old `rewardDebt` underflows or gives a bonus |
| Claim with too little reward balance | debt kept | pending set to 0 and lost |

4. Precision: the step is `rate * dt * 1e18 / supply`. With 1000 units per second of a 6-decimal token, `dt = 2` and a supply of 1e24 this is `2e21 / 1e24 = 0`. Whoever triggers an update each block burns everyone's reward. Look for a scale of 1e18 combined with low-decimal rewards and large supplies.
5. Rate resets: in `notifyRewardAmount` the remaining reward is added and spread over a new period. If anyone may call it, or a zero amount is accepted, the end can be pushed away again and again. Check too that `rewardRate <= balance / duration` does not count the stakers' own deposits when tokens are shared.
6. Several pools: changing an allocation weight without updating all pools re-prices the past. Adding the same stake token twice splits its balance.
7. Delegated claims: `claimFor(user)` should pay the user. If it also compounds or swaps, a third party picks the moment and the price.
8. Epoch systems: vote, unlock, transfer, vote again in the same epoch; a checkpoint at exactly the boundary second; gauges removed with unclaimed shares.
9. Invariant: `sum(earned) + paid <= distributed`, and no stake path changes another user's `earned` downward.

## Evidence to keep
- The path without its checkpoint, index values at each step, and what each user received against an exact pro-rata calculation.

## When to stop
Once one sequence pays out more than was earned or destroys someone's claim. Note the other rows as passed or not run.

## Common mistakes
- Calling it a theft when a short deposit earns exactly its time-weighted part.
- Using one staker only, where almost every fault is invisible.
