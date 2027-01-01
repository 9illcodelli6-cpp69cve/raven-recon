---
name: governance-and-timelock
description: Load for on-chain voting, Governor contracts, timelocks, multisig modules and vote-escrow systems. Tests vote counting, snapshot use, proposal life cycle, delay bypass and executor rights.
pack: web3
mode: offline
when: file:solidity, file:vyper
cwe: CWE-841, CWE-863
tools: contract
ops: analyzers.evm_abi_surface
---
# Governance and Timelock

## Purpose
Governance owns everything else, so its flaws inherit the highest impact. Show that a decision can be passed, executed or blocked by someone without the votes or the waiting time which the system promises.

## Boundaries
- Nothing is proposed, voted on or queued on a real DAO. A test proposal is visible to all holders and cannot always be taken back.
- Buying a majority on the market is a design risk. Report it only if the code lets somebody borrow or reuse votes.

## Workflow
1. Draw the state machine from the code: propose, delay, vote, succeed, queue, wait, execute, expire, cancel, veto. Note the guard on each edge and whether each state can be left twice.
2. Voting power. Read at a **past** checkpoint (`getPastVotes(account, snapshot)` with the snapshot in an earlier block) it resists loans; read by `balanceOf` or `getVotes` at the time of the vote it does not (`flash-vote` detector). Beanstalk lost its treasury in April 2022 since a supermajority borrowed for one transaction could run `emergencyCommit` immediately.
3. Counting: transfer after voting and vote again; delegate to self and to another; locked and staked copies of the same token both counted; a sum kept in `uint96` or a checkpoint array that merges two writes in one block wrongly.
4. Quorum and threshold: taken from the snapshot supply or from the live one? Does burning, bridging or an empty early supply make the quorum trivial? Are abstentions counted towards it on purpose?
5. Proposal identity. In OpenZeppelin's Governor the id is a hash of targets, values, calldatas and description, so a stranger could copy a proposal, become its proposer and cancel it (CVE-2023-34234, answered in 4.9.1 by a `#proposer=` suffix in the description). Custom forks often lack that answer.
6. Timelock:
   - Who holds proposer, executor, canceller and admin? An executor role for `address(0)` means everybody, by design, and then ordering and `predecessor` matter.
   - Does any privileged contract accept a caller other than the timelock: the old deployer, a guardian with more than pause rights, a module on the multisig?
   - Can the delay be set to zero by the same batch which it should delay? `updateDelay` must only be callable by the timelock itself.
   - Reentrancy between execute and mark-as-done: this let executors of an early OpenZeppelin `TimelockController` take over (CVE-2021-39167).
7. Payload honesty: the target's code may change between vote and execution. Before EIP-6780 a `CREATE2` contract could be destroyed and redeployed with other code, as in the Tornado Cash governance takeover of May 2023. Proxies, and a target address that has no code yet when the vote starts, still make that possible, so check whether `extcodehash` is pinned.
8. Blocking: can a small holder fill the limit of active proposals, or spam cancel, so that honest changes never pass?

## Evidence to keep
- State diagram with the faulty edge, and the test that walks it, including block numbers of snapshot, vote and execution.
- Votes the attacker owned permanently as opposed to those counted.

## When to stop
When one harmless payload (set a counter in your mock target) executes without authority. Do not write a treasury-draining payload.

## Common mistakes
- Reporting centralised multisig control that the project documents openly.
- Using `vm.roll` past the delay and then describing the delay as bypassed.
