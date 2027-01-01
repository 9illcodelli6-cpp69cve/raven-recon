---
name: cosmos-sdk-module-review
description: Load for Cosmos SDK modules, IBC middleware and chains built on them. Checks message signers, ante handler bypass, keeper authority, block hook panics, store keys, module accounts and decimal maths.
pack: web3
mode: offline
when: file:go+path:*keeper*, file:go+path:*x/*, file:go+tech:*cosmos*
cwe: CWE-862, CWE-754, CWE-400
---
# Cosmos SDK Module Review

## Purpose
A module is trusted code inside a state machine shared by all users. Two outcomes dominate: value created or moved without authority, and a panic or error at a place where nobody catches it, which halts the chain.

## Boundaries
- Reproduce with keeper unit tests, `simapp` or a private single-node chain. A halting message sent to a public network, testnets included, stops other people's nodes.
- Note the exact SDK, CometBFT and ibc-go versions in `go.mod`, including `replace` lines: known advisories are usually out of scope or duplicates unless the chain forked the code.

## Workflow
1. Entry points: `MsgServer` methods, `AnteHandler` decorators, `BeginBlock`, `EndBlock`, `PreBlock`, hooks, IBC callbacks, governance handlers, genesis import, and CosmWasm or EVM bindings into keepers.
2. **Signer against actor.** The signer is the field in `cosmos.msg.v1.signer` (older: `GetSigners`). Does the handler act on that field or on another address in the message? For administrative messages: `msg.Authority != k.GetAuthority()` present?
3. **Ante bypass.** Checks done only in the ante handler are skipped for nested messages: `authz.MsgExec`, `gov` proposals, `group`, interchain accounts, contract-sent messages. For each rule in a decorator ask whether it unpacks nested messages to their full depth.
4. **Panic map.** `runTx` recovers panics in message execution; block hooks have no such net, and an error returned there also stops the node. List everything reachable from hooks with user data: `sdk.NewCoin` with a negative amount or bad denomination, `Quo` by zero, `MustUnmarshal`, slice index, `math.Int` beyond 256 bits, a send that fails because of a blocked address or a disabled denomination.
5. **Unpaid work.** Hooks run without an effective gas limit. Can a cheap message add entries to a queue that is walked in full each block?
6. Store: keys from variable-length parts without a length prefix let an iterator for user `ab` read the entries of `abc`. Delete during iteration, and check that a genesis export and import gives the same state.
7. Bank: may users send to module accounts that compare their balance with a book value? Are those in the blocked list? Which accounts hold `Minter` or `Burner`, and through which message?
8. Atomicity: after an error, was state written already? In a handler the whole message rolls back, but in hooks and IBC callbacks it does so only with `CacheContext`, and `write()` must run after the last failure point. A swallowed error is the sign.
9. IBC: packet data checked against channel and port; the same denomination over another channel is another asset; refund on timeout **and** error acknowledgement, each once; middleware order; callbacks to contracts that re-enter before the commitment is removed.
10. Decimals: `LegacyDec` has 18 places and rounds to nearest in `Quo` and `Mul`. Use the `Truncate` variants for payouts. Simulate many small users against one large one.

## Evidence to keep
- Message JSON or Go test, module version, state before and after, or the panic's stack with the block height at which the local node stops.

## When to stop
One halt, one unauthorised effect or one broken supply invariant on the local chain.

## Common mistakes
- Reporting a panic in `DeliverTx` code as a chain halt without checking recovery.
- Ignoring upgrade handlers, which run once with all state and no second try.
