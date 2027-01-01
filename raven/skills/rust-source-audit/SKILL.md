---
name: rust-source-audit
description: Load when reviewing Rust services, libraries, nodes or parsers. Looks beyond memory safety at release-mode arithmetic, panics on hostile input, unsafe contracts, layer order and cancelled futures.
pack: code-report
mode: offline
when: file:rust
cwe: CWE-190, CWE-248, CWE-119, CWE-367
tools: routes
---
# Rust Source Audit

## Purpose
The compiler already rules out a class of bugs. This review spends its time where it does not help: logic, numeric casts, `unsafe` promises, panics, and async code that stops half-way.

## Boundaries
- `cargo build` and `cargo check` execute `build.rs` and procedural macros from the tree. Do neither in the sandbox; the operator's disposable lab is the place.
- Panic findings count as availability issues. Check that the program rewards them (nodes and consensus clients often do, web services rarely) before investing.

## Workflow
1. Open `Cargo.toml`: features, `[profile.release] overflow-checks`, `panic = "abort"`, git dependencies, `forbid(unsafe_code)`.
2. Arithmetic. In release builds plain `+ - *` wrap silently unless overflow checks are on. Mark balances, lengths, indexes and timestamps. `as` truncates and changes sign without complaint; `try_into` does not. `saturating_*` can hide a wrong balance just as well.
3. Panics reachable from input: `unwrap`, `expect`, `[i]`, `&s[a..b]` on a non-character boundary, `copy_from_slice` with unequal length, division by zero, `Duration` subtraction, `RefCell::borrow_mut`, `todo!`. Ask what dies: one task, or the process.
4. `unsafe` blocks. Write down the contract each block needs (length, alignment, validity, aliasing, lifetime) and find the safe public function that could break it. Hot spots: `from_raw_parts`, `set_len`, `transmute`, `get_unchecked`, `MaybeUninit::assume_init`, manual `impl Send` or `Sync`, FFI callbacks.
5. Serde: missing `deny_unknown_fields` where signatures cover the text, `#[serde(default)]` on a security field, `flatten` absorbing extras, untagged enums that match an earlier variant than intended.
6. Web layers. `raven-active routes ./src` extracts axum, actix-web and Rocket handlers; check its unguarded ones against the order of calls. In axum, `.layer()` covers the routes that were added before it; a route appended afterwards has no auth. In actix-web, check the scope on which `wrap` sits. Extractors returning `Option<User>` accept anonymous callers.
7. Async: a future dropped by `select!`, a timeout or a client disconnect stops at its last `.await`. Look for state changed before and settled after that point, like a debit without credit.
8. Common with other languages: `Path::join` with an absolute argument replaces the base; `format!` inside `sqlx::query` or `diesel::sql_query`; `Command` arguments beginning with `-`.
9. Nodes and chains: iteration over `HashMap`, floats, system time and locale in state transition code break determinism.

## Evidence to keep
- Build profile and feature set that make the path live.
- For unsafety: the violated contract, the safe caller, and Miri or sanitizer output from the lab.
- For wraps: concrete input values and the resulting number.

## When to stop
- All `unsafe` blocks have a written contract and a caller check, and input-facing crates have been searched for casts and panics.
- Undefined behaviour without a reachable safe caller is a code-quality note; ask the operator if the program wants it.

## Common mistakes
- Reporting every `unwrap`, including those on constants and on locks.
- Testing overflow in a debug build, where it panics, and describing that as the production result.
- Skipping `tests/` and `fuzz/`, which reveal the inputs the authors already feared.
