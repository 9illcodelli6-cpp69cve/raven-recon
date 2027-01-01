---
name: token-hooks-erc777-721-1155
description: Load when contracts mint, escrow or move NFTs or hook-carrying tokens. Checks receiver callbacks on both sides, batch handling, spoofed collections and receivers that trust callback arguments.
pack: web3
mode: offline
when: file:solidity
cwe: CWE-841, CWE-346, CWE-20
tools: contract
---
# Token Hooks: ERC-777, 721, 1155

## Purpose
Hooks create two problems: the sender loses control in the middle of its own function, and the receiver gets a call from somebody it has to identify. Review both, as they are usually written by different people.

## Boundaries
- Use your own test collections and a local ERC-1820 registry. Do not send NFTs to live marketplaces or vaults "to see what happens": many have no way back.
- Marketplaces and lending desks for NFTs hold unique items; a single wrongly released token in the test is the complete proof.

## Workflow
**When your code sends or mints**
1. Hook order:

| Standard | Called | Relative to balances |
|---|---|---|
| ERC-777 | sender's `tokensToSend` | **before** the change |
| ERC-777 | receiver's `tokensReceived` | after the change |
| ERC-721 `_safeMint`, `safeTransferFrom` | `onERC721Received` | after the token's change, in the middle of **your** function |
| ERC-1155 | `onERC1155Received`, `onERC1155BatchReceived` | after balances, sometimes before the supply is counted |

2. For `_safeMint`: is the per-wallet count, `claimed[user]`, `totalMinted` or whitelist nonce written first? Re-enter `mint` from the receiver and count tokens. OpenZeppelin's `ERC1155Supply` before 4.3.3 updated total supply after the hook, which misled anything that divided by it.
3. In ERC-777 the sender hook runs while `balanceOf` is still old on both sides. `balanceAfter - balanceBefore` bookkeeping nested through it credits one transfer twice.
4. Refusal: a receiver that reverts blocks push-style auctions (refunding the previous bidder in NFT form), liquidations and batch mints. A receiver can also revert after seeing an unwanted random trait.

**When your code receives**

5. `onERC721Received(operator, from, tokenId, data)` can be called by anyone. `msg.sender` is the collection: is it compared with the expected one? Without that, a fake collection "deposits" id 1, and the record points to the valuable id 1.
6. Who gets credit: `from`, `operator` or an address decoded from `data`? An approved operator can deposit someone else's item in its own name.
7. A plain `transferFrom` does not run the hook. Items that arrive this way have no record: stuck, or claimable by the first user of a `skim`.
8. Batches: arrays of different length, the same id twice, zero amounts, empty arrays that still return the magic value. Caps checked per entry against a stored total fail for repeated ids.
9. Id assumptions: collections that are ERC-721 and ERC-1155 at once, contracts with `supportsInterface` answering true to everything, ids above `uint128` in packed storage, and pre-standard tokens such as CryptoPunks with offers in place of approvals.
10. Approval residue: does escrow clear or respect `approve` made before the deposit? The collection clears it on transfer if it is standard; custom ones may not.

## Evidence to keep
- Trace with the callback frame and the stale read below it, or the forged callback and the record it produced.
- Token ids and owners at the beginning and end.

## When to stop
One additional token, one false deposit record, or one blocked essential function.

## Common mistakes
- Recommending `safeTransferFrom` everywhere: it adds a callback to paths that had none.
- Overlooking that an ERC-20 accepted by governance today may be an upgradeable token that gains hooks.
