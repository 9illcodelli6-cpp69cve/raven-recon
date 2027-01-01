---
name: erc20-integration-assumptions
description: Load when a contract accepts ERC-20 tokens it does not control. Tests what breaks with fee, rebasing, non-returning, pausable, multi-address, low or high decimal and approval-strict tokens.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-252, CWE-682, CWE-754
tools: contract
ops: analyzers.solidity_lint_review
---
# ERC-20 Integration Assumptions

## Purpose
List what the code silently expects of a token, then check each expectation against the tokens that can really enter. The result is either an accounting hole or a documented limit.

## Boundaries
- Establish the accepted set before hunting: fixed list, governance list, or any address. Many programs reject "weird token" reports for lists they curate; quote the sentence that decides it.
- Use mock tokens in tests, or the real token on a local fork with `deal`. No purchases and no transfers on a live network.

## Workflow
1. Grep `transfer`, `transferFrom`, `approve`, `balanceOf`, `decimals`, `permit`. The contract tool's `unchecked-return`, `fee-on-transfer`, `strict-balance` and `arbitrary-from` hits are the starting list.
2. Walk this table and mark the line that assumes the opposite:

| Behaviour | Seen in | What breaks |
|---|---|---|
| No return value | USDT on mainnet, BNB | `IERC20.transfer` with a decoded `bool` reverts: funds stuck |
| Returns `false`, no revert | some older tokens | unchecked call credits a deposit that never came |
| Takes a fee | deflationary tokens; USDT has a switch, at zero so far | credited amount above received amount |
| Balance moves by itself | stETH, aTokens, AMPL | cached balances drift; yield has no owner, or a loss hits the last user |
| Non-zero to non-zero `approve` reverts | USDT | second use of a router path fails for good |
| Reverts on zero amount | LEND style | one zero reward blocks a whole claim |
| Block list or pause | USDC, USDT | a push payment to a listed user blocks a queue or a liquidation |
| Two addresses, one balance | some proxied tokens | `sweep(token)` guards bypassed |
| 6, 8, 2 or more than 18 decimals | USDC, WBTC, GUSD | `10 ** (18 - decimals)` underflows or rounds to zero |
| `uint96` amounts | UNI, COMP | larger values revert, and an infinite approval reads back as `type(uint96).max` |
| Hooks | ERC-777 style | reentrancy |

3. Check library gaps. `SafeERC20` in OpenZeppelin checks that the address has code; Solmate's `SafeTransferLib` leaves that to the caller, so a transfer on a token not yet deployed succeeds and credits nothing. That matters with deterministic addresses.
4. Look at received-amount measurement. `balanceAfter - balanceBefore` is right for fees, yet it opens a path of its own if a nested deposit can happen between both reads.
5. Look at who loses. A shortfall shared by all users is a slow drain for the last one out; a shortfall limited to the caller is their own problem.
6. Write one test per surviving row with a mock that changes only that behaviour. Assert the sum of credited balances against `token.balanceOf(vault)`.

## Evidence to keep
- The policy text on supported tokens, the listing function and its guard.
- Mock or real token address, credited against held amounts, and the first user whose withdrawal fails.

## When to stop
When each row is marked safe, broken or not reachable. Extra mocks for tokens nobody can list add noise.

## Common mistakes
- Reporting fee-on-transfer on a protocol that says in its documentation that it is unsupported.
- Treating `approve(0)` first as a fix for everything: `forceApprove` handles both kinds.
- Overlooking native ETH sentinels such as `0xEeee…EEeE` that go through the same path as tokens.
