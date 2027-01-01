---
name: solana-anchor-review
description: Load for Solana programs in Rust, with or without Anchor. Covers account validation, PDA seeds, signer and owner checks, CPI targets, account closing, duplicate accounts and Token-2022 behaviour.
pack: web3
mode: offline
when: file:rust+path:*anchor*, file:rust+tech:*solana*, file:rust+path:*programs/*
cwe: CWE-862, CWE-345, CWE-843
---
# Solana and Anchor Review

## Purpose
The caller supplies every account an instruction touches. Security is therefore one long list of questions of the form "how do we know that this account is the one we think?". Find the account with no answer.

## Boundaries
- Tests run in LiteSVM, `solana-program-test` or a private `solana-test-validator`. Cloning accounts from mainnet into it is reading; sending to devnet is not needed.
- A program id and its upgrade authority are facts to record. Key custody of the authority is outside the code review.

## Workflow
1. For each instruction make a row per account: type, mutable, signer, owner check, relation to the other accounts, who picks it. Anchor types cover part of that:

| Declared as | Proves | Does not prove |
|---|---|---|
| `Account<'info, T>` | owner program and discriminator | that it belongs to this user or market |
| `Signer` | signature | authority over the vault |
| `Program<'info, X>` | program id | |
| `UncheckedAccount`, `AccountInfo` | nothing | read the `/// CHECK:` text and the handler |
| items of `remaining_accounts` | nothing | every check must be by hand |

2. Relations: look for `has_one`, `constraint`, `seeds`, `token::mint`, `token::authority`, `address`. A vault token account checked for its mint but not for its authority lets the caller pass their own.
3. PDAs: user-dependent seeds present (otherwise one global account); canonical bump stored or found by `find_program_address`, never taken from an argument in `create_program_address`; variable-length seeds side by side collide ("ab"+"c" and "a"+"bc"); the same seed prefix for two account types.
4. CPI: `invoke` with a program account from the caller is arbitrary execution, and with `invoke_signed` it lends the PDA's signature. After a CPI that changes an account, its deserialised copy is stale until `reload()`.
5. Duplicate accounts: pass one account as both `from` and `to`, or as two positions. Two copies are loaded, and the last write wins. Check what the Anchor version in `Cargo.lock` rejects by itself.
6. Lifecycle: `init_if_needed` with fields not checked on the second call allows re-initialisation; manual closing that only drains lamports can be undone in the same transaction by refunding rent. Use `close = receiver`, or wipe and reassign.
7. Without Anchor: compare `account.owner == program_id`, the type tag, length, `is_signer`, and writes to read-only accounts. Sysvars and the instructions sysvar must be checked by address; Wormhole lost 120,000 ETH in February 2022 because a deprecated loader accepted a fake one.
8. Arithmetic: is `overflow-checks = true` in the workspace profile? `as u64` truncates regardless.
9. Token-2022: transfer fees (received below sent), transfer hooks, permanent delegate, frozen default state, and a mint with close authority that returns with other decimals. Does the program accept any mint under `InterfaceAccount`?
10. Permissionless creation: someone else creates the associated token account or the pool PDA first. `init` then fails for good; is there a way on?

## Evidence to keep
- The row with the missing relation, the substituted account with its address and owner, and logs plus balances from the local test.

## When to stop
When one substituted account is accepted and changes value or authority.

## Common mistakes
- Searching for EVM reentrancy: CPI depth is limited, and only direct self-recursion is permitted.
- Accepting a `/// CHECK:` comment as evidence that someone checked it.
