---
name: precision-and-rounding-loss
description: Load for fixed-point math in Solidity or Vyper. Finds division order, rounding direction, truncating casts, zero results and unchecked wraps that can be repeated or scaled into a real loss.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-682, CWE-190, CWE-681
tools: contract
ops: analyzers.solidity_lint_review
---
# Precision and Rounding Loss

## Purpose
Separate harmless dust from arithmetic that pays an attacker. A rounding fault becomes a finding when it can be looped cheaply, when it hits a zero or a boundary, or when a tiny denominator makes one unit worth a lot.

## Boundaries
- Calculation and fuzzing run locally; no target is needed.
- Do not claim theft for a loss borne only by the person who sends the transaction.

## Workflow
1. Take the tool's `divide-before-multiply`, `rounding-direction`, `unsafe-downcast` and `integer-overflow` hits, then read by hand every `/`, `mulDiv`, `>>`, `unchecked`, `uint128(`, `int256(` and assembly `div`. The last is not covered by checked arithmetic at all.
2. For each division write three notes: which party benefits from the floor, the largest error in asset units, and how often a caller may trigger it. Value entering the protocol should round up, value leaving should round down. Interest on debt rounds up; collateral value rounds down.
3. Search zero results: `fee = amount * bps / 10_000` is zero for `amount < 10_000 / bps`. For an 18-decimal token nobody cares; with a 0- or 2-decimal token, or on a chain where gas is almost free, compute `value per call` against `gas per call`.
4. Search paired conversions: assets to shares and back, debt to scaled debt and back, tick to price and back. If one direction floors and the other floors too, loop `a -> b -> a` and watch for growth.
5. Casts. Solidity 0.8 checks arithmetic but never explicit casts: `uint128(x)` keeps the low bits. Ask whether an attacker reaches `2**128` with a worthless token that has a huge supply. Negative `int` to `uint` is the same trap.
6. Exponents: `10 ** (a - b)` with a below b reverts, which can freeze a market at listing. `block.timestamp` products packed in `uint32` end in 2106, and that is no finding.
7. Compounding: simple interest per accrual makes the total depend on how often somebody calls `accrue()`. Estimate the yearly difference, and check the opposite case too: with frequent calls and low principal the index step rounds to nothing and lenders earn nothing.
8. Formalise with a stateless fuzz test against a wide reference:
```solidity
function testFuzz_roundTrip(uint256 x) public view {
  x = bound(x, 1, 1e30);
  assertLe(v.toAssets(v.toShares(x)), x);           // no free value
  assertApproxEqAbs(v.toAssets(v.toShares(x)), x, 2); // bounded dust
}
```
Halmos or a `mulmod`-based reference helps where the fuzzer misses narrow bands.

## Is it worth reporting?
| Error | Repeatable | Verdict |
|---|---|---|
| 1 wei of an 18-decimal asset | yes | no |
| 1 unit where one unit is a large share | yes | yes, give the loop and the net gain |
| Whole amount lost in a downcast | once | yes, high |
| Fee avoided by splitting into n calls | yes | only if the fee saved exceeds gas |

## Evidence to keep
- The expression with units, the concrete inputs, exact and returned results, and gain minus gas at a stated gas price.

## When to stop
When the worst-case error times realistic repetitions stays below its cost. Keep that line of arithmetic as your answer.

## Common mistakes
- Sending a list of Slither `divide-before-multiply` hits without an amount.
- Overlooking that the rounded value is later a **denominator** or an authorisation condition such as `shares > 0`.
