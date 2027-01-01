---
name: wallet-signing-ui-review
description: Load when the target is a wallet, signer extension, mobile wallet or WalletConnect client. Compares what the confirmation screen shows with what is signed, and checks origin, chain and permission handling.
pack: web3
mode: guided
when: path:*wallet*+file:javascript, path:*wallet*+file:typescript, path:*wallet*+file:apk, tech:*metamask*, tech:*walletconnect*
cwe: CWE-451, CWE-346, CWE-357
ops: analyzers.postmessage_review, analyzers.evm_abi_lookup, analyzers.unicode_normalization_review
---
# Wallet Signing UI Review

## Purpose
The approval screen is the wallet's security boundary. Show a request whose display leads a careful user to approve something else, or one that gets round the approval.

## Boundaries
- Use a new wallet profile with a throw-away seed, connected to anvil (chain id 31337), and a test page that the operator hosts on loopback. Never import a seed with value.
- Only the operator presses confirm, and nothing is broadcast to a public chain.
- No lure pages for others, and no imitation of real brands: a neutral page labelled as a test is sufficient.

## Workflow
1. List the provider methods from source or from the injected object: `eth_sendTransaction`, `personal_sign`, `eth_signTypedData_v4`, `eth_sign`, `wallet_addEthereumChain`, `wallet_switchEthereumChain`, `wallet_sendCalls`, `wallet_requestPermissions`; for Solana `signTransaction` and `signAllTransactions`.
2. Follow each from page to background to popup. Origin must come from the browser's sender data, not from the message. Review `window.postMessage` bridges with `analyzers.postmessage_review`, then iframes: whose origin is shown if a cross-site frame asks?
3. Display tests, each with the raw request saved beside the picture:

| Input | The wallet should |
|---|---|
| Typed data whose `domain.chainId` is not the active chain | refuse or warn strongly |
| `Permit`, `PermitSingle`, `setApprovalForAll`, unlimited amounts | name spender, token and amount in words |
| Extra fields missing from `types` | not show them as signed |
| Token or contract names with right-to-left marks, line breaks or look-alike letters | neutralise them |
| Long messages with the decisive line below the fold | force scrolling |
| `personal_sign` with 32 raw bytes or a hash | warn: content cannot be known |
| Sign-in message whose domain differs from the page | warn (EIP-4361) |
| Unknown selector | show as unknown, not as the nearest match from a public signature list |
| EIP-7702 authorisation | explain that code is delegated; chain id 0 means all chains |

4. Races: request A is shown, B arrives; does confirm apply to A? Change account or chain while the popup is open. Queue fifty requests and look at what the last click approves. Is there a delay against a click meant for something else?
5. Simulation: is the preview bound to the state at signing? A contract that behaves differently by `block.number`, `coinbase` or `gasprice` shows a gain in preview and a loss on chain. Look for wording that presents the preview as certain.
6. Networks: adding a known chain id with a foreign RPC, or a custom chain with the currency symbol of another. Can a page replace the RPC of an existing network?
7. Discovery and sessions: EIP-6963 name, icon and `rdns` are self-declared, as is WalletConnect metadata. Is the verified state shown separately? Do revoked sessions still receive signatures?
8. Hand-over links: does a deep link open the approval with a pre-filled origin?

## Evidence to keep
- Raw request, screenshot of the prompt, signed bytes, and decoded meaning in four columns.
- Wallet version, platform, settings such as blind signing.

## When to stop
When one prompt and its signed meaning differ in asset, amount, recipient, chain or origin. Cosmetic differences go into a single note.

## Common mistakes
- Reporting that users can be talked into signing a correctly displayed permit.
- Testing with warnings switched off in the settings.
