---
name: proxy-upgrade-and-storage-layout
description: Load for upgradeable contracts (UUPS, transparent, beacon, diamond, minimal clones) to check upgrade authority, implementation safety, slot collisions and layout changes between versions.
pack: web3
mode: offline
when: file:solidity
cwe: CWE-664, CWE-665, CWE-862
tools: contract
ops: analyzers.storage_layout_diff, analyzers.storage_layout_slots, analyzers.storage_layout_review, analyzers.evm_abi_compare
---
# Proxy Upgrades and Storage Layout

## Purpose
Answer three questions for each proxy: who can change the code, what happens if somebody talks to the implementation directly, and whether version N+1 reads the bytes version N wrote.

## Boundaries
- Layouts come from the compiler or from read-only storage queries. An upgrade is rehearsed on a fork of the pinned block with `vm.prank` of the real admin; nothing is signed or broadcast.
- A pending upgrade seen in a timelock may be confidential to the team. Keep it inside the report.

## Workflow
1. Identify the kind. ERC-1967 slots: implementation `0x360894…bbc`, admin `0xb53127…103`, beacon `0xa3f0ad…d50`. A 45-byte `363d3d373d3d3d363d73…` body is an ERC-1167 clone and can never be upgraded. A `diamondCut` selector means EIP-2535.
2. Upgrade authority: in UUPS the check lives in `_authorizeUpgrade` of the **implementation**, so each new version must carry it again. An override with an empty body, or one in a parent that a child replaces, hands the proxy to anyone. Losing `UUPSUpgradeable` in an upgrade freezes the code for good.
3. Implementation taken alone: uninitialised plus a reachable `delegatecall` is dangerous. OpenZeppelin 4.1 to 4.3.1 UUPS implementations could be destroyed that way (CVE-2021-41264). Since EIP-6780 (Cancun) `selfdestruct` removes code only in the creating transaction, so on current mainnet re-rate old "brick the implementation" claims; check the rules of the actual chain.
4. Compare layouts. Have the operator run `forge inspect <C> storageLayout --json` at both commits and give both to `analyzers.storage_layout_diff`. Read as breaking: a new variable above old ones, a changed parent order, a type that changed width, a struct member added where the struct sits inline or in an array, a `__gap` not reduced by exactly the slots used.
5. ERC-7201 namespaced storage (OpenZeppelin 5 upgradeable): recompute the slot, `keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))`, and compare it with the constant. A copied constant gives two modules one namespace.
6. Selector clashes: `analyzers.evm_abi_compare` with proxy and implementation ABIs. In non-transparent designs a clash silently shadows a function. For diamonds also check facets that share `AppStorage` but were compiled from different versions of the struct.
7. State that does not travel: constructor assignments and inline initial values of non-constant variables stay in the implementation; immutables do travel, in code, and change with each upgrade.
8. Prove corruption: fork, read a user's position, upgrade, read again, and assert the difference.

## Evidence to keep
- Both layouts with commit ids, the differing slot rows, and decoded values before and after on the fork.
- For authority: the call from an arbitrary address and the new value of the implementation slot.

## When to stop
One corrupted field with monetary meaning proves the layout fault. Do not catalogue every shifted variable by hand: attach the diff.

## Common mistakes
- Reporting a missing `__gap` in a contract that nothing inherits from.
- Diffing layouts built with different compiler settings or from the wrong contract name.
- Forgetting beacons: one unprotected beacon owner controls every proxy behind it.
