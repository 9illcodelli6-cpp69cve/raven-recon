---
name: near-rust-contract-review
description: Load for NEAR smart contracts in Rust (near-sdk). Covers asynchronous promises and callbacks, state kept after failed calls, NEP-141 transfer calls, storage staking, private methods and access keys.
pack: web3
mode: offline
when: file:rust+path:*near*, file:rust+tech:*near*
cwe: CWE-841, CWE-862, CWE-400
---
# NEAR Rust Contract Review

## Purpose
On NEAR a cross-contract call is a message that runs in a later block. What EVM auditors call one transaction becomes several, with strangers' calls in between and no common rollback. Nearly all serious bugs come from forgetting that.

## Boundaries
- Use `near-workspaces` with its local sandbox, or unit tests with `VMContextBuilder`. Neither testnet nor mainnet accounts are involved.
- Building a contract runs `build.rs` and macros of foreign crates; the operator decides where.

## Workflow
1. Method list: each `pub fn` in the `#[near]` (or `#[near_bindgen]`) impl is callable by anybody. Tag it `#[init]`, `#[payable]`, `#[private]`, view, or open.
```
grep -nE 'pub fn|#\[(private|payable|init|near|callback)' -r src | less
```
2. **Callbacks.** Each method named in `.then(...)` must be `#[private]`. If not, a stranger's contract can attach `resolve_x` to a promise of its own and so choose arguments and result. Also check that it handles `PromiseError`: `env::promise_result` or `#[callback_result]`, with refund on failure.
3. **State after failure.** Changes made before the promise stay when the promise fails. For each external call write down: state before, state if callee fails, state if the **callback** runs out of gas or panics. In the last case nothing restores the balance, so the callback needs enough static gas and must not contain `unwrap` on user data.
4. **Interleaving.** Between call and callback others act. A balance read earlier and written in the callback, or `withdraw` called twice before the first resolve, is NEAR's reentrancy. Deduct first and restore in the callback, or set a per-account lock.
5. NEP-141: `ft_on_transfer` must check `predecessor_account_id` against the allowed token; the return value is the **unused** amount, and the token contract refunds it. Errors: returning 0 on refusal keeps the money; crediting `sender_id` when `msg` names someone else; `ft_resolve_transfer` when the receiver has spent or unregistered meanwhile.
6. Identity: `signer_account_id` is the origin of the whole chain and plays the role of `tx.origin`. Use the predecessor for authorisation. `assert_one_yocto` on transfers and admin actions makes sure a full-access key was used.
7. Storage staking: 1 NEAR pays for 100 kB. If users create entries without paying (`storage_deposit`), the contract's balance is locked at small cost to an attacker. Is the deposit refunded when the entry is removed, and to the right account? Does `storage_unregister(force)` destroy a pending claim?
8. Deposits: a failed transfer refunds the **contract**, not the user. Callback needed there too.
9. Collections: equal prefixes for two maps share the storage; nested maps need the key inside the prefix; changing a struct without `migrate` makes the state unreadable. Is a migration method `#[private]` or owner-gated?
10. Numbers: release builds wrap unless `overflow-checks = true` is in the Cargo profile. `u128` in JSON must be `U128`. `env::random_seed` is known to the block producer.

## Evidence to keep
- Receipt order (call, interleaved call, callback) with balances of each account from the sandbox.
- For missing `#[private]`: receipts of the callback attached to the second account's own promise. A plain call carries no promise result, and its panic proves no protection.

## When to stop
One duplicated payment, one lost deposit or one forged callback in the sandbox.

## Common mistakes
- Looking for EVM reentrancy inside a single receipt, which cannot happen.
- Treating an attached deposit to a non-payable method as a loss: the macro panics and it is returned.
