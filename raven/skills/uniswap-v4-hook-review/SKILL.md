---
name: uniswap-v4-hook-review
description: Load for Uniswap v4 hooks and contracts that use the PoolManager directly. Checks caller and pool authentication, permission bits, delta settlement, identity of the swapper and dynamic fees.
pack: web3
mode: offline
when: file:solidity+path:*hook*, file:solidity+tech:*uniswap*
cwe: CWE-862, CWE-682, CWE-346
tools: contract
---
# Uniswap v4 Hook Review

## Purpose
In v4 the pool logic is trusted and the hook is not: anyone may create a pool that names the hook, and the hook may change amounts. Check that the hook's own money and bookkeeping survive hostile pools, hostile routers and rounding.

## Boundaries
- Use the project's `v4-core` at its pinned version, with a fresh local `PoolManager`. Do not initialise pools on a shared network, because pool creation there is permanent and public.
- Losses of liquidity providers who chose an openly documented fee-taking hook are not a defect.

## Workflow
1. Read the base contract. Is every callback restricted to the `PoolManager`? An `afterSwap` or `beforeSwap` open to all lets a stranger write any delta or credit. Cork Protocol lost funds in May 2025 over hook data taken from an unauthorised caller.
2. **Pool authentication.** `initialize` is permissionless. If one hook contract serves several pools, is state keyed by `PoolId`, and does the hook accept only keys it registered? Test a second pool with the attacker's worthless token and the same hook: does any reward, oracle or vault balance mix?
3. Permission bits sit in the low 14 bits of the hook address. Compare `getHookPermissions()` with the deployed address and the implemented functions. A bit without code makes operations revert; code without its bit is never run, so a limit inside it does not exist. The four `ReturnDelta` bits need their parent flag.
4. **Who swaps?** `sender` in the callbacks is the router, and not the user. Allow lists, discounts and per-user limits built on it apply to everybody behind that router; values from `hookData` are self-declared unless signed.
5. Delta signs. For the caller, negative means owed to the pool and positive means receivable. `amountSpecified < 0` is exact input. Make a table of zeroForOne × exact in/out, and run all four: a fee or custom curve taken from the wrong currency in one quadrant is the commonest arithmetic fault.
6. Settlement inside `unlock`: for each currency `sync`, transfer, `settle`, or `take`. `sync` without a following `settle`, and donations between them, shift the amount credited. Native currency is `address(0)` and is settled through `msg.value`; check that one payment is not counted for two settles.
7. Custom accounting (`beforeSwapReturnDelta`): round in favour of the pool in all directions. Fuzz 1 wei trades and round trips, since there is no core curve below to catch the error.
8. Liquidity callbacks: a revert in `beforeRemoveLiquidity` or `afterRemoveLiquidity` locks the providers' funds. What external call, pause or block list can cause it? Just-in-time penalties: are they computed from the position with its `salt` or from the owner alone?
9. Dynamic fees: who may call the update, is the override flag set where `beforeSwap` returns a fee, and is the maximum (1,000,000 = 100%) excluded?
10. Nested operations: a hook which swaps in its own pool skips its own callbacks. Bookkeeping that relies on seeing each swap then misses these.

## Evidence to keep
- The `PoolKey` used, the quadrant, deltas returned and settled, and the hook's balances per currency before and after.

## When to stop
One unauthorised state change, or one sequence after which the hook owes more than it owns.

## Common mistakes
- Testing solely through the project's router, which sends honest `hookData`.
- Reporting the absence of slippage checks in the hook: limits belong to the router, unless the hook alters the amounts afterwards.
