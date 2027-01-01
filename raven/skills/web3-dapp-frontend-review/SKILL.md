---
name: web3-dapp-frontend-review
description: Load for the web front end of a DeFi, NFT or bridge application. Covers how addresses, calldata, RPC and token data reach the signing call, sign-in with a wallet, leaked service keys and script supply chain.
pack: web3
mode: guided
when: tech:*wagmi*, tech:*web3*, tech:*ethers*, tech:*walletconnect*, tech:*viem*, path:*/swap*+has:js, path:*/bridge*+has:js, param:chainid, param:tokenaddress
cwe: CWE-79, CWE-829, CWE-345, CWE-290
checks: xss.dom_params, cors.misconfig, redirect.open
tools: jsrecon
ops: analyzers.dom_sinks_scan, analyzers.csp_parse, analyzers.resource_integrity_review, analyzers.postmessage_review, analyzers.secrets
---
# Web3 dApp Front-End Review

## Purpose
On these sites script execution is not about cookies: whoever controls the page controls the transaction that the visitor is asked to sign. Trace everything that feeds `to`, `data`, `value` and `spender`.

## Boundaries
- Use a test wallet with no value, pointed to a local chain, and reject prompts that would reach a real one. Reading the prompt is the evidence.
- Keys found in bundles are reported, not used. Checking an RPC key against billing or changing sponsor policies is outside the permission.
- Text stored in token names or profile fields goes only into your own items, harmless and labelled, and is removed afterwards.

## Workflow
1. `start_collection` for the in-scope hosts, then ask the operator for `raven-active jsrecon <url> --scope <host>` and search the result for `writeContract`, `sendTransaction`, `signTypedData`, `encodeFunctionData`, `0x` addresses, `chainId`, `rpc`, `paymaster`, `relayer`, `subgraph`.
2. Build a source table for each contract call: constant in bundle, configuration JSON, API answer, URL parameter, local storage, token list, on-chain data. Parameters like `?ref=`, `?to=`, `?token=`, `?rpc=`, `?contract=`, `?slippage=` which reach the call without a visible warning are findings with one click.
3. `active_scan(urls, checks=["xss.dom_params","redirect.open"])` on pages with parameters. For hits load `xss-dom-source-to-sink` and describe the impact as an altered transaction.
4. Foreign strings: token symbol, pool name, NFT metadata, `tokenURI` SVG, ENS text records, governance proposals in Markdown, subgraph fields. Each is written by strangers and displayed to everybody. See `xss-markdown-and-rich-text` and `xss-svg-and-file-render`.
5. Protection around the page, with `analyzers.csp_parse` and `analyzers.resource_integrity_review`: third-party scripts without integrity, tag managers, `script-src` with wildcards, `frame-ancestors` missing on pages with a connect or approve button.
6. Precedents to weigh the supply chain: injected script through a stolen edge API key (BadgerDAO, 2021), a hijacked wallet-connector package (Ledger Connect Kit, December 2023), altered signing interface for one customer (Safe and Bybit, February 2025). You cannot test these, but floating versions loaded at run time and public write access are observable.
7. Wallet sign-in: nonce from server, single use and bound to the browser session; domain, URI, chain id and expiry checked on the server; address recovered from the signature rather than read from JSON; contract wallets checked by ERC-1271 on the right chain. Try the same signature twice, and for a second of your own accounts.
8. Back-end endpoints that trust an address in path or body: portfolio notes, e-mail alerts, referral payouts, allow-list signatures, sponsored transactions. Who can request a signature for whom? Use two own wallets and `idor-two-account-replay`.
9. Key exposure by class:

| In the bundle | Meaning |
|---|---|
| RPC key limited by origin | expected |
| RPC or indexer key with admin scope | report |
| Paymaster or relayer key with no policy | report: others spend the gas budget |
| Private key or mnemonic | critical, hand over at once, do not derive balances in a report |

## Evidence to keep
- URL or stored text, the intercepted prompt with recipient and data decoded, and the unaltered prompt for comparison.

## When to stop
When the prompt shows your marker address in place of the project's. Reject it there.

## Common mistakes
- Calling every wallet address in a bundle a leak.
- Presenting infinite default approvals as a vulnerability of the site: it is advice unless a promise says otherwise.
