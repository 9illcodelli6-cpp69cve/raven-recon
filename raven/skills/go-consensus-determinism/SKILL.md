---
name: go-consensus-determinism
description: Load for Go state machines, execution clients and consensus layers where two honest nodes must compute identical results. Hunts map order, clocks, floats, local config, encoding and validator-set errors.
pack: web3
mode: offline
when: file:go+path:*consensus*, file:go+path:*abci*, file:go+path:*keeper*, file:go+path:*core/vm*
cwe: CWE-758, CWE-362, CWE-754
---
# Go Consensus Determinism

## Purpose
Find input that makes two correct nodes disagree on state, block validity or the validator set. The effect is a fork or a halt, and programs rate both near the top, provided an outsider can trigger it.

## Boundaries
- Everything runs as several nodes on one machine (`docker compose` or processes on loopback). Malformed consensus messages are not sent to public peers, not even one.
- Distinguish what the program pays for: crash of one node, halt of the network, and split are separate classes. Pure resource exhaustion is often excluded.

## Workflow
1. Draw the boundary. Deterministic zone: block execution, `ProcessProposal`, validation, hash and encoding functions. Free zone: mempool, `PrepareProposal`, `ExtendVote`, RPC, logs, metrics. Only flows from free into deterministic count.
2. Search the deterministic zone:
```
grep -rnE 'range [a-zA-Z.]+|time\.Now|math/rand|float(32|64)|go func|select \{|os\.(Getenv|Hostname)|runtime\.|unsafe|%p' --include=*.go ./x ./core | grep -v _test.go
```
3. Evaluate each hit:

| Source | Harmless when | Harmful when |
|---|---|---|
| Map iteration | keys sorted first, or commutative sum | writes, events in the hash, early `return`, first error wins, gas differs by order |
| `sort.Slice` | keys unique | equal keys, order not fixed across Go versions |
| Floats | display | any comparison or cast, since some architectures fuse multiply-add |
| `time.Now` | telemetry | expiry inside execution; block time should be used |
| Goroutines | results joined by index | appended in order of completion |
| Protobuf `map` fields | never hashed | marshalled without deterministic mode |
| Node settings, pruning, cache hits | query path | gas or result depends on them |

4. Result hash: CometBFT covers code, data, gas wanted and gas used per transaction. Logs are free, but a **gas** difference from a warm cache or a retry splits the chain as effectively as a wrong balance.
5. Recovery: a `recover()` in the deterministic zone that also catches local faults (closed database, full disk) turns a fault of one node into a state difference.
6. Encoding: are non-canonical forms accepted (leading zeros, unknown fields, trailing bytes, duplicate keys)? Two byte strings with one meaning give two hashes, and one cached verdict may be applied to the other.
7. Integers: negative `big.Int` with `Mod` against `Rem`, `int` on 32 bits, `uint64` subtraction in stake or height, `len` cast to `uint8`.
8. Validator set and votes: updates act at a defined later height (H+2 in CometBFT); which set verifies evidence, vote extensions and commits at the edge? Look for pending entries that survive removal, duplicate keys, zero or negative power, and total power overflow.
9. Proof: run the same block sequence on two instances, vary only the suspected factor, and compare app hashes; or loop the function several hundred times in one test, because Go randomises map order at each `range`.

## Evidence to keep
- The code path from attacker input to the diverging value, both app hashes with height, and node logs showing the mismatch.
- Share of stake or privilege the attacker needs, stated plainly.

## When to stop
Two local nodes disagree, or the local network cannot continue after one message from an ordinary participant.

## Common mistakes
- Reporting every map loop. Most are sorted or sum up.
- Proving divergence between nodes with different binaries or settings that operators must not change.
