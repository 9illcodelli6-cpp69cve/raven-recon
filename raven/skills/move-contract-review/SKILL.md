---
name: move-contract-review
description: Load for Move packages on Aptos or Sui. Covers signer and capability checks, abilities, generic type confusion, shared objects, package upgrades, arithmetic that does not abort and flash-loan receipts.
pack: web3
mode: offline
when: file:move
cwe: CWE-862, CWE-843, CWE-682
---
# Move Contract Review

## Purpose
Move's type system prevents copied coins and classic reentrancy. What remains is authority, generics, arithmetic and upgrades. Spend the time there, and keep apart the two dialects, whose storage models differ completely.

## Boundaries
- `aptos move test`, `sui move test` and a local network cover everything here. No publishing on devnet or testnet is necessary.
- Dependencies pinned to a git branch are themselves a remark; fetch them outside the sandbox.

## Workflow
1. Surface: `grep -rnE '(public|entry|friend|package).*fun ' sources/`. `public` is callable by any module and composable; `entry` by transactions; `public(friend)` and `public(package)` only inside.
2. Authority:
   - Aptos: a `&signer` parameter proves only who signed. Is `signer::address_of(s)` compared with owner or used as the key? Functions that take `address` in place of a signer deserve a look.
   - Aptos objects: a stored or returned `ConstructorRef`, `TransferRef`, `MintRef` or `ExtendRef` is a master key. Who can get a reference?
   - Sui: a capability object in the arguments proves possession. Does it also carry the id of the pool it governs (`cap.pool_id == object::id(pool)`)? If not, the owner of pool A administers pool B, and creating a pool is often free.
3. Abilities: `copy` or `drop` on a receipt, debt or ticket destroys its meaning. A flash-loan receipt must have **no** ability, hold pool id, type and amount, and be compared on repayment. `store` on a Sui object lets owners transfer it freely past the module's own rules.
4. Generics: `withdraw<T>` with a caller-chosen `T`. Is there a comparison with the type recorded at creation? Two pools of type `<A,B>` and `<B,A>`, a fake coin with equal name, or an unused phantom parameter are the tests.
5. Arithmetic: `+ - *` abort on overflow and integer division by zero aborts as well. Left shift silently loses high bits, and casts abort. Cetus on Sui lost over 200 million dollars in May 2025 through a hand-written overflow check for a shift with the wrong bound. Re-derive every constant in custom `u256` maths, then treat rounding as in `precision-and-rounding-loss`.
6. Aborts as denial: a loop over a growing `vector`, `table::borrow` with an absent key, or a strict `assert!` on a third party's state in a withdrawal.
7. Sui specifics: shared objects are writable by all through public functions; old package versions remain callable for ever, so shared state needs a `version` field checked in each function; `init` runs only at first publication and not after an upgrade; dynamic fields left at deletion are lost.
8. Aptos specifics: `init_module` once only; resource accounts and their signer capability; fungible assets with dispatchable hooks bring foreign code into a transfer.
9. Randomness: functions that use on-chain randomness must be private `entry`, or a wrapper aborts on a bad result.
10. Write each attack as an ordinary test with explicit assertions, without `#[expected_failure]`: green then means that the attack was accepted.

## Evidence to keep
- Function signature, missing comparison, and a two-actor test with `test_scenario` (Sui) or created signers (Aptos).
- Package address and version which are really deployed.

## When to stop
One foreign object or type accepted, or one arithmetic input giving value for nothing.

## Common mistakes
- Carrying over Solidity checklists for reentrancy and approval.
- Assuming that an audit of the newest version closes the older published one.
