---
name: foundry-invariant-testing
description: Load to turn suspected accounting or state-machine weaknesses into stateful Foundry invariant tests with handlers, ghost variables and useful coverage, and to read failures correctly.
pack: web3
mode: offline
when: file:solidity
tools: contract
---
# Foundry Invariant Testing

## Purpose
Let a fuzzer search call sequences for you. The quality depends on two things only: properties that would matter if false, and handlers that reach deep states. This skill builds both.

## Boundaries
- Local EVM only, no fork RPC inside long campaigns: thousands of remote reads burden the provider and make results unstable.
- The project's own build scripts, `ffi` and dependencies are foreign code. The operator decides to run them; check `foundry.toml` for `ffi = true` beforehand.
- The sandbox behind `run_command` has no network, and `forge` may be missing. In that case hand over files and the command.

## Workflow
1. Start from the generated skeleton: `raven-active contract --path ./src --contracts Vault --invariants --json inv.json`, field `invariant_tests`. It compiles to nothing useful until each TODO is filled.
2. Write properties in four groups, strongest first:

| Group | Example |
|---|---|
| Solvency | `asset.balanceOf(vault) >= vault.totalOwed()` |
| Conservation | ghost deposits minus ghost withdrawals equals tracked total |
| Monotonic | index, nonce, epoch never fall; share price falls only with `ghost_loss` |
| No free value | no actor's end value exceeds inputs plus booked yield |

3. Handler per contract: a few actors, `bound` instead of `vm.assume`, realistic amounts, plus the environment as actions: `warp(1 s..7 days)`, `setPrice(±20%)`, `donate(token)`, `liquidate`. Include the hostile ones: token transfer straight to the contract, zero amounts, self as receiver, two calls in one block.
4. Ghost variables record facts from **outside** (balances actually moved), never values copied from the contract under test. Otherwise the test repeats the bug.
5. Configure:
```toml
[invariant]
runs = 256
depth = 128
fail_on_revert = false
```
Use `targetContract(address(handler))` so that the fuzzer does not call the protocol directly with noise. Run once with `fail_on_revert = true` to see which actions always fail.
6. Prove the harness before trusting a green run: print a success counter per action and assert that none is zero; then plant a bug (flip a rounding, remove a checkpoint) and confirm that the suite turns red.
7. Run `forge test --match-contract VaultInvariant -vvv`. On failure Foundry prints a shrunk sequence. Copy it into an ordinary unit test with fixed values and reduce by hand to the shortest version.
8. Triage the failure: property wrong, handler impossible (acted as the contract itself, unrealistic price), or real bug. Ask whether an unprivileged actor can produce every step.
9. For deeper search use coverage-guided fuzzers (Echidna, Medusa) with the same handler, and Halmos for single-call arithmetic properties with symbolic input.

## Evidence to keep
- Property in words and code, seed, runs and depth, action counters, and the reduced unit test.
- For a clean result: the list of properties that held and the sizes used. That is a statement about the search and not a proof.

## When to stop
When counters are healthy, a planted bug is detected, and longer runs add no new states. Move on rather than raising `runs` by a factor of ten.

## Common mistakes
- Hundreds of thousands of calls of which 99% revert.
- One actor only, which hides theft between users.
- An invariant that compares a variable with itself through a getter.
