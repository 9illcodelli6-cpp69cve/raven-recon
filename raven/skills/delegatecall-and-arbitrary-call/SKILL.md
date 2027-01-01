---
name: delegatecall-and-arbitrary-call
description: Load when Solidity code executes calls with caller-influenced target or data, such as routers, multicall, executors, account modules, plugin systems and delegatecall libraries.
pack: web3
mode: offline
when: file:solidity
cwe: CWE-829, CWE-668, CWE-862
tools: contract
ops: analyzers.solidity_lint_review, analyzers.evm_abi_selector
---
# Delegatecall and Arbitrary Call

## Purpose
Decide what identity and what storage an attacker borrows when they steer a call. `call` lends the contract's **address** (its tokens, allowances, roles); `delegatecall` lends its **storage** too.

## Boundaries
- Payloads in tests do one visible, harmless thing: change a marker slot or move a mock token. No generic drain contract is produced or stored.
- If live users have approvals on the contract, the report goes out before any further polishing.

## Workflow
1. Gather sites: `.call(`, `.delegatecall(`, `functionCall`, `functionDelegateCall`, `execute(`, `multicall(`, `aggregate(`, assembly `call`. Tool detectors: `arbitrary-call`, `arbitrary-delegatecall`, `msg-value-reuse`, `storage-write`.
2. For each record target, selector, arguments, value and who sets them. Partial control counts: a fixed selector with a free target, or a free tail of `data`.
3. Inventory what the contract's address is worth: token balances, allowances granted **to** it, roles it holds elsewhere, being a trusted `msg.sender` (bridge endpoint, vault strategy), ETH.
4. Attack the filter and not the idea:

| Filter | Way around to test |
|---|---|
| Target must not be token X | another token with approvals; a second address of the same token |
| Selector deny list | `transferFrom` blocked but `permit`, `increaseAllowance`, `safeTransferFrom`, `burnFrom` open |
| Target allow list | an allow-listed proxy whose storage is empty in **our** context. Furucombo (February 2021) delegated to a listed Aave proxy, which read its implementation from the caller's storage |
| Reads first 4 bytes of `data` | inner `bytes` with a non-standard ABI offset, so the checked word is not the used one |
| `target.code.length > 0` | attacker contract has code |

5. Delegatecall specifics: storage layouts must match; an empty target succeeds and does nothing; `address(this)` guards stored as immutable (`onlyDelegateCall`) still hold; `msg.sender` and `msg.value` persist.
6. Payable batching: `multicall` by delegatecall lets each inner call see the same `msg.value`. Two deposits, one payment. Every inner function that reads `msg.value` is affected, and refunds of `address(this).balance` in it make it worse.
7. Callback entry points that decode a target from `data` are arbitrary calls as well: swap callbacks, `onFlashLoan`, `executeOperation`.
8. Return handling: raw `.call` to an address without code is success. A transfer helper built on it then credits nothing (`erc20-integration-assumptions`). In the other direction, an attacker-chosen callee can return huge data: see `gas-griefing-and-unbounded-loops`.
9. Proof: a victim approves the router in the test, a stranger sends one transaction, the victim's mock balance drops. For delegatecall: `vm.load` of the owner slot before and after.

## Safe shapes
Separate executor with no allowances or roles; allowance pulled by the router and sent to the executor in the same transaction; typed adapters instead of raw bytes; selector check on the re-encoded inner data.

## Evidence to keep
- Exact calldata, decoded one level at a time, with the free parts highlighted.
- The privilege used, and where the contract obtained it.

## When to stop
First effect that the caller could not have had from their own address.

## Common mistakes
- Reporting a smart account or a governor because it can make any call: that is its function; the authorisation in front of it is what counts.
- Omitting that a stateless router with no approvals and no balance has nothing to lose.
