---
name: foundry-fork-proof-of-concept
description: Load to prove a contract bug against real deployed state on a local fork, with pinned block, honest assumptions, measured profit and a local-node run that a triager can repeat.
pack: web3
mode: offline
when: file:solidity, file:vyper
ops: analyzers.evm_abi_lookup, analyzers.evm_abi_selector
---
# Foundry Fork Proof of Concept

## Purpose
Produce one file and one command which make a stranger agree: real bytecode, real configuration at a fixed block, an attacker with no special rights, and numbers.

## Boundaries
- All transactions go to the local fork. Forbidden on any public RPC, testnets included: `cast send`, `forge script --broadcast`, `forge create`, raw transactions. Bind anvil to 127.0.0.1.
- The RPC address often contains an API key: read it from an environment variable and keep it out of files, logs and the report.
- The agent sandbox is offline, so the operator runs forked tests. Hand over the file, the block number and the exact command.

## Workflow
1. Pin the facts: chain, block, proxy and implementation address at that block, and verified source equal to the in-scope commit. Read implementation and settings at the block with `cast storage` and `cast call --block N`.
2. Skeleton:
```solidity
import {Test} from "forge-std/Test.sol";
import {IERC20} from "forge-std/interfaces/IERC20.sol";
contract PoC is Test {
  IERC20 constant USDC = IERC20(0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48); // mainnet
  address attacker = makeAddr("attacker");
  function setUp() public { vm.createSelectFork(vm.envString("RPC_URL"), 21_000_000); }
  function test_exploit() public {
    uint256 b0 = USDC.balanceOf(attacker);
    vm.startPrank(attacker); /* one call per step, commented */ vm.stopPrank();
    assertGt(USDC.balanceOf(attacker), b0, "no profit");
  }
}
```
3. Use cheats for the setting, never for the exploit:

| Cheat | Acceptable | Spoils the proof |
|---|---|---|
| `deal` | attacker's starting capital, noted as flash-loanable | balance of the victim contract |
| `vm.prank` | attacker, or an ordinary user you created | owner, keeper, oracle, unless compromise of it is the topic |
| `vm.warp` | waiting a stated time | skipping a delay without mention |
| `vm.mockCall`, `vm.store`, `vm.etch` | documented missing precompile | the contract under test |

4. Report result as: capital needed, steps, gain, victims' loss, fees and gas. `console2.log` in whole units with decimals.
5. Add a control: the same steps with the patched line (`vm.etch` of a fixed build is fine here) or without the decisive call. It must not gain.
6. Second proof on a node, for programs that want more than a unit test: `anvil --fork-url $RPC_URL --fork-block-number N --host 127.0.0.1`, then run steps as separate transactions from a local account with `--rpc-url http://127.0.0.1:8545`. That catches a proof which works only within a single test transaction.
7. Chain details: set `evm_version` to that of the chain; anvil has no Arbitrum system contracts at `0x64` and up, and its OP Stack behaviour has to be enabled. Check `chainid` before you sign typed data.
8. Repeat from a clean clone with a new `RPC_URL`. Archive access is needed for old blocks; say so.

## Evidence to keep
- PoC file, `foundry.toml`, dependency versions, command, full `-vvvv` output, and the block number in the first line of the report.

## When to stop
With the smallest profitable or damaging run. Optimising the amount, or automating it for several pools, makes a tool rather than a proof.

## Common mistakes
- Forking `latest`, so that the proof breaks tomorrow.
- `deal` on rebasing or proxy tokens which writes the wrong slot: check the balance afterwards, or use a holder from a pool.
- Hiding an assumption in `setUp` that the triager finds first.
