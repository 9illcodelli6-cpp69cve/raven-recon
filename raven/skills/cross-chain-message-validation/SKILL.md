---
name: cross-chain-message-validation
description: Load when a contract receives messages from another chain through LayerZero, CCIP, Axelar, Wormhole, Hyperlane, native rollup bridges or a custom relayer. Checks endpoint, origin, sender, replay and failure handling.
pack: web3
mode: offline
when: file:solidity, file:rust, file:vyper
cwe: CWE-346, CWE-294
tools: contract
---
# Cross-Chain Message Validation

## Purpose
The receiving function usually mints or releases assets. Prove that each message it accepts came from the right endpoint, chain and contract, is processed once, and cannot strand or duplicate value when it fails.

## Boundaries
- Use the protocol's local simulator or two anvil instances with a mock relayer that you wrote. No test messages over a public relayer network.
- The messaging provider's own verification is normally a separate program. Here the subject is the application's use of it.

## Workflow
1. Find receivers and their gate:

| Provider | Receiver | Must be checked |
|---|---|---|
| LayerZero V1 | `lzReceive` | caller is the endpoint, source path equals trusted remote with full length |
| LayerZero V2 | `_lzReceive` in an OApp | `peers[srcEid]` set and equal; overrides keep the base check |
| Chainlink CCIP | `ccipReceive` | router, `sourceChainSelector`, decoded `sender`, allowed tokens |
| Axelar | `_execute` | gateway validated the call; source chain **and** source address strings compared, including letter case |
| Wormhole | VAA parsing | `valid` flag, emitter chain, emitter address, hash consumed |
| Hyperlane | `handle` | mailbox, origin domain, sender, expected ISM |
| OP Stack | via messenger | caller is messenger and `xDomainMessageSender()` is the peer |
| Arbitrum L1 to L2 | direct call | sender is the peer's **aliased** address (`+ 0x1111000000000000000000000000000000001111`) |

2. Origin pair: a mapping from sender only, without its chain, lets the same address on another chain speak. An unset peer equals `bytes32(0)`; find out what sends a zero there.
3. Address identity. The same address on two chains need not be the same owner: a multisig or smart account may be undeployed on the target and claimable by somebody else. Messages that credit `msg.sender` of the source on the destination need an explicit recipient.
4. Replay: consumed id stored before the effect, and scoped by chain. Look for retry functions which skip it, and for `emergency` paths.
5. Payload: types and lengths on both sides, `uint64` amounts against `uint256`, decimals that differ per chain (shared decimals truncate the remainder; who keeps the dust?), and message type bytes that collide after an upgrade of only one side.
6. Failure: source burned, destination reverts. Is there a retry, and who chooses the gas? In LayerZero V1 a blocking app stops the channel for everybody after one failing payload, and user-supplied `adapterParams` with low gas made that reachable. In V2 check that enforced options exist for each message type.
7. Ordering: does an "unlock" before "lock", or an outdated rate message after a newer one, change state?
8. Fees: `quote` against `msg.value`, refund address controlled by the user, and fees paid from contract balance when `msg.value` is short.
9. Write the negative test first: wrong chain, wrong sender, same message twice, each expected to revert. Whichever passes is the finding.

## Evidence to keep
- The gate with the comparison missing or wrong, and the configuration value (peer, remote, domain) read from the deployment at a fixed block.
- Trace from forged or replayed message to minted balance in the local pair.

## When to stop
As soon as one unauthorised message changes state, or the full table has passed for each deployed route.

## Common mistakes
- Blaming a missing app-level check which the inherited base contract performs.
- Testing only chain A to B; the return path is often a different contract.
