---
name: evm-precompile-and-client-differences
description: Load for EVM-compatible chains, rollups and execution clients with custom precompiles or modified opcodes, and for contracts ported between chains. Finds behaviour that differs from what Solidity code assumes.
pack: web3
mode: offline
when: file:go+path:*precompile*, file:rust+path:*precompile*, file:go+path:*core/vm*, file:solidity+path:*precompile*
cwe: CWE-758, CWE-862, CWE-670
tools: contract
---
# EVM Precompile and Client Differences

## Purpose
Custom precompiles join two worlds: EVM call semantics and native chain code. Check that caller identity, static context, rollback, value and gas mean the same on both sides. For contracts, find assumptions that fail on the chain where they are deployed.

## Boundaries
- Differential tests use local binaries of the clients. Divergence between mainnet clients can split a live network: report it only through the client team's private channel, with no public issue or test vector.
- No crafted transaction goes to a shared network for comparison.

## Workflow
**Stateful precompiles**
1. Read the dispatcher, then ask for every method:

| Question | Failure known from practice |
|---|---|
| Called by `delegatecall` or `callcode`: whose identity and value are used? | Moonbeam and Aurora (2022): a contract called by a victim acted with the victim's identity or with unspent value |
| Called in `staticcall`: is writing refused? | view functions that change state |
| Inner frame reverts: does the native state revert too? | bank or staking change survives while the EVM side is undone |
| EVM state still dirty in memory while native code reads the store | balances minted or lost at commit |
| `msg.value` sent to a non-payable method | coins stuck or doubled |
| Gas charged before work and for input size | cheap heavy calls |
| Panic on short, long or misaligned input | halt of the node |

2. Test in nested form: call, change balance, call the precompile, revert the outer frame inside `try`, continue. Compare native and EVM views afterwards.
3. Allow lists by `tx.origin`, or "only direct calls by EOAs", are no longer reliable with EIP-7702 delegated accounts.

**Standard precompiles**

4. Failure semantics: `ecrecover` gives **empty** output for invalid input, so assembly reading its old output buffer sees stale memory. Curve precompiles fail the call and consume the gas. A call to a missing precompile succeeds with empty output: BLS12-381 (`0x0b` to `0x11`) exists since Pectra, P-256 at `0x100` on mainnet since Fusaka (EIP-7951) and earlier on rollups that took RIP-7212; both give empty output for an invalid signature. Require the output length.
5. Cost and warmth: addresses warm by default, repricing of modular exponentiation in later forks, hard-coded gas stipends.

**Chain differences that break ported contracts**

6. Check per target chain: `block.number` on Arbitrum approximates the L1 number; `prevrandao` is constant there; `PUSH0` needs Shanghai or later; ZKsync's native VM derives `CREATE` and `CREATE2` addresses differently and forwards ETH sends by other gas rules; L1 data fees are not in `gasleft()`; native coin with an ERC-20 face counts one balance under two names.

**Clients**

7. Run the same state tests on two implementations (`evm statetest` in geth and its counterpart in the other) and compare state root, logs hash and gas. Mutate near limits: memory expansion, return data aliasing, journal rollback, access list, delegation codes. The geth identity precompile once returned a shallow copy that later writes could alter (CVE-2020-26241), a good model for what to look for.

## Evidence to keep
- Minimal bytecode or contract, both results side by side, client versions and fork configuration.
- For identity faults: a diagram of frames with the `msg.sender` seen by the native code.

## When to stop
One test vector that differs, or one precompile call that acts for somebody else.

## Common mistakes
- Comparing clients under different fork rules.
- Assuming that Foundry emulates the chain: custom precompiles are absent in a plain fork.
