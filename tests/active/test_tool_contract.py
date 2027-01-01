"""Vulnerable contracts and their fixed twins for the offline ``contract`` tool (all written for this test)."""
import json

import pytest

from raven.active.engine import merge_findings
from raven.active.session import coerce_params
from raven.active.tools import contract as tool
from raven.active.web3.project import Project, SourceError, split_sources

HEAD = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 {
    function totalSupply() external view returns (uint256);
    function balanceOf(address a) external view returns (uint256);
    function allowance(address a, address b) external view returns (uint256);
    function transfer(address to, uint256 v) external returns (bool);
    function transferFrom(address f, address t, uint256 v) external returns (bool);
    function approve(address s, uint256 v) external returns (bool);
}
library SafeERC20 {
    function safeTransfer(IERC20 t, address to, uint256 v) internal { require(t.transfer(to, v)); }
    function safeTransferFrom(IERC20 t, address f, address to, uint256 v) internal { require(t.transferFrom(f, to, v)); }
}
abstract contract Ownable {
    address public owner;
    error NotOwner();
    constructor(address o) { owner = o; }
    modifier onlyOwner() { _checkOwner(); _; }
    function _checkOwner() internal view { if (owner != msg.sender) revert NotOwner(); }
    function transferOwnership(address o) public virtual onlyOwner { require(o != address(0)); owner = o; }
}
abstract contract ReentrancyGuard {
    uint256 private _status = 1;
    modifier nonReentrant() { require(_status != 2, "reentrant"); _status = 2; _; _status = 1; }
}
"""


def audit(src, **params):
    result = tool.run(None, coerce_params(tool, {"files": src, **params}))
    json.dumps(result.to_dict())
    return result


def kinds(src, **params):
    return {f.check_id[len("contract."):] for f in audit(HEAD + src, **params).findings}


BANK = """
contract Bank {
    mapping(address => uint256) public balances;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        %s
    }
}"""
CALL = '(bool ok, ) = msg.sender.call{value: amount}(""); require(ok);'

GUARDED = """
contract Bank is ReentrancyGuard {
    mapping(address => uint256) public balances;
    function deposit() external payable nonReentrant { balances[msg.sender] += msg.value; }
    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        _pay(msg.sender, amount);
        balances[msg.sender] = 0;
    }
    function _pay(address to, uint256 amount) internal { (bool ok, ) = to.call{value: amount}(""); require(ok); }
    function move(address to, uint256 v) external %s {
        require(balances[msg.sender] >= v);
        balances[msg.sender] -= v;
        balances[to] += v;
    }
}"""

READ_ONLY = """
contract Pool is ReentrancyGuard {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public reserve;
    function join() external payable nonReentrant { shares[msg.sender] += msg.value; totalShares += msg.value; reserve += msg.value; }
    function exit() external nonReentrant {
        uint256 s = shares[msg.sender];
        uint256 out = s * reserve / totalShares;
        shares[msg.sender] = 0;
        reserve -= out;
        %s
    }
    function price() external view returns (uint256) { return totalShares * 1e18 / reserve; }
}"""
PAY = '(bool ok, ) = msg.sender.call{value: out}(""); require(ok);'

GUARD = """
contract Farm is Ownable {
    uint256 public rate;
    address public oracle;
    bool public paused;
    constructor() Ownable(msg.sender) {}
    function setRate(uint256 r) external onlyOwner { _set(r); }
    function pause() external onlyOwner { paused = true; }
    function unpause() external onlyOwner { paused = false; }
    function configure(uint256 r) external %s { _set(r); }
    function _set(uint256 r) internal { require(r < 1e18); rate = r; }
}"""

PRIV = """
contract Box is Ownable {
    IERC20 public token;
    address public keeper;
    constructor(IERC20 t) Ownable(msg.sender) { token = t; }
    function setKeeper(address k) external %s { keeper = k; }
    function work() external { require(msg.sender == keeper); require(token.approve(owner, 1)); }
}"""

DRAIN = """
contract Till is Ownable {
    using SafeERC20 for IERC20;
    constructor() Ownable(msg.sender) {}
    receive() external payable {}
    function rescue(IERC20 token, address to, uint256 amount) external %s { token.safeTransfer(to, amount); }
}"""

MINT = """
contract Coin is Ownable {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    constructor() Ownable(msg.sender) {}
    function mint(address to, uint256 v) external %s { totalSupply += v; balanceOf[to] += v; }
    function burn(uint256 v) external { balanceOf[msg.sender] -= v; totalSupply -= v; }
}"""

DEBIT = """
contract Coin {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    constructor() { balanceOf[msg.sender] = 1e24; }
    function approve(address s, uint256 v) external returns (bool) { allowance[msg.sender][s] = v; return true; }
    function transferFrom(address from, address to, uint256 v) external returns (bool) {
        %s
        balanceOf[from] -= v;
        balanceOf[to] += v;
        return true;
    }
}"""

SELF = """
contract Coin {
    mapping(address => uint256) public balanceOf;
    constructor() { balanceOf[msg.sender] = 1e24; }
    function transfer(address to, uint256 v) external {
        uint256 a = balanceOf[msg.sender];
        uint256 b = balanceOf[to];
        require(a >= v);
        balanceOf[msg.sender] = a - v;
        balanceOf[to] = %s;
    }
}"""

PULL = """
contract Zap {
    using SafeERC20 for IERC20;
    function zap(IERC20 t, address from, address to, uint256 v) external { t.safeTransferFrom(%s, to, v); }
}"""

MODIFIER = """
contract Vaultish {
    address public admin = msg.sender;
    uint256 public fee;
    modifier onlyAdmin() { %s _; }
    function setFee(uint256 f) external onlyAdmin { fee = f; }
}"""

INIT = """
contract Proxied {
    address public admin;
    bool private done;
    constructor() { done = true; }
    function initialize(address a) external { %s admin = a; }
    function act() external view returns (uint256) { require(msg.sender == admin); return 1; }
}"""

UUPS = """
abstract contract UUPSUpgradeable {
    bytes32 internal constant SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    function upgradeTo(address n) external { _authorizeUpgrade(n); assembly { sstore(SLOT, n) } }
    function _authorizeUpgrade(address n) internal virtual;
}
contract Logic is UUPSUpgradeable {
    address public immutable boss = msg.sender;
    modifier onlyBoss() { require(msg.sender == boss); _; }
    function _authorizeUpgrade(address) internal override %s {}
}"""

OPEN_IMPL = """
abstract contract Initializable {
    uint8 private _initialized;
    modifier initializer() { require(_initialized == 0); _initialized = 1; _; }
    function _disableInitializers() internal { _initialized = 255; }
}
contract Logic is Initializable {
    address public boss;
    %s
    function initialize(address b) external initializer { require(b != address(0)); boss = b; }
}"""

VAULT = """
contract Vault {
    using SafeERC20 for IERC20;
    IERC20 public immutable asset;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    constructor(IERC20 a) { asset = a; }
    function totalAssets() public view returns (uint256) { return asset.balanceOf(address(this)); }
    function _toShares(uint256 v) internal view returns (uint256) { return %s; }
    function deposit(uint256 v) external returns (uint256 s) {
        s = _toShares(v);
        asset.safeTransferFrom(msg.sender, address(this), v);
        totalSupply += s;
        balanceOf[msg.sender] += s;
    }
    function redeem(uint256 s) external {
        uint256 v = s * (totalAssets() + 1) / (totalSupply + 1e6);
        balanceOf[msg.sender] -= s;
        totalSupply -= s;
        asset.safeTransfer(msg.sender, v);
    }
}"""

ROUND = """
contract Vault {
    using SafeERC20 for IERC20;
    IERC20 public immutable asset;
    mapping(address => uint256) public balanceOf;
    uint256 public supply;
    uint256 public pot;
    constructor(IERC20 a) { asset = a; }
    function deposit(uint256 v) external {
        uint256 s = v * (supply + 1e6) / (pot + 1);
        asset.safeTransferFrom(msg.sender, address(this), v);
        pot += v; supply += s; balanceOf[msg.sender] += s;
    }
    function withdraw(uint256 v) external {
        uint256 s = %s;
        balanceOf[msg.sender] -= s; supply -= s; pot -= v;
        asset.safeTransfer(msg.sender, v);
    }
}"""

SPOT = """
interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }
interface ITwap { function consult(address t, uint256 v) external view returns (uint256); }
contract Lender {
    using SafeERC20 for IERC20;
    IPair public immutable pair; ITwap public immutable twap; IERC20 public immutable cash;
    mapping(address => uint256) public collateral;
    mapping(address => uint256) public debt;
    constructor(IPair p, ITwap t, IERC20 c) { pair = p; twap = t; cash = c; }
    function post() external payable { collateral[msg.sender] += msg.value; }
    function value(uint256 v) public view returns (uint256) { %s }
    function borrow(uint256 v) external {
        debt[msg.sender] += v;
        require(value(collateral[msg.sender]) >= debt[msg.sender] * 2);
        cash.safeTransfer(msg.sender, v);
    }
}"""

ORACLE = """
interface IFeed { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }
contract Price {
    IFeed public immutable feed;
    constructor(IFeed f) { feed = f; }
    function price() external view returns (uint256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        %s
        return uint256(answer) * 1e10;
    }
}"""

SIG = """
contract Payer {
    address public immutable signer;
    mapping(address => uint256) public nonces;
    constructor(address s) payable { signer = s; }
    function claim(address payable to, uint256 v, uint256 deadline, uint8 a, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline);
        bytes32 h = keccak256(abi.encode(%s));
        address who = ecrecover(h, a, r, s);
        require(%s);
        to.transfer(v);
    }
}"""
GOOD_HASH = "to, v, deadline, nonces[to]++, block.chainid, address(this)"
GOOD_WHO = "who != address(0) && who == signer"

SIG_KEY = """
contract Once {
    address public immutable signer;
    mapping(bytes32 => bool) public used;
    constructor(address s) payable { signer = s; }
    function claim(address payable to, uint256 v, uint8 a, bytes32 r, bytes32 s) external {
        bytes32 h = keccak256(abi.encode(to, v, block.chainid, address(this)));
        bytes32 key = %s;
        require(!used[key]);
        used[key] = true;
        address who = ecrecover(h, a, r, s);
        require(who != address(0) && who == signer);
        to.transfer(v);
    }
}"""

EXEC = """
contract Router is Ownable {
    using SafeERC20 for IERC20;
    mapping(address => bool) public allowed;
    constructor() Ownable(msg.sender) {}
    function allow(address t, bool v) external onlyOwner { allowed[t] = v; }
    function run(IERC20 token, uint256 v, address target, bytes calldata data) external {
        %s
        token.safeTransferFrom(msg.sender, address(this), v);
        (bool ok, ) = target.%s(data);
        require(ok);
    }
}"""

RETURN = """
contract Stake {
    IERC20 public immutable token;
    mapping(address => uint256) public staked;
    constructor(IERC20 t) { token = t; }
    function stake(uint256 v) external { %s; staked[msg.sender] += v; }
    function leave(uint256 v) external { staked[msg.sender] -= v; require(token.transfer(msg.sender, v)); }
}"""

FEE = """
contract Multi {
    using SafeERC20 for IERC20;
    mapping(address => mapping(address => uint256)) public held;
    function put(address token, uint256 v) external {
        %s
    }
}"""

DIVMUL = """
contract Fees {
    uint256 public total;
    mapping(address => uint256) public owed;
    function accrue(uint256 v, uint256 days_, uint256 parts) external { owed[msg.sender] = %s; }
}"""

CAST = """
contract Pack {
    using SafeERC20 for IERC20;
    IERC20 public immutable token;
    mapping(address => uint128) public held;
    constructor(IERC20 t) { token = t; }
    function put(uint256 v) external { %s token.safeTransferFrom(msg.sender, address(this), v); held[msg.sender] += uint128(v); }
    function take(uint128 v) external { held[msg.sender] -= v; token.safeTransfer(msg.sender, v); }
}"""

SWAP = """
interface IRouter {
    function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline)
        external returns (uint256[] memory);
}
contract Seller {
    using SafeERC20 for IERC20;
    IRouter public immutable router;
    constructor(IRouter r) { router = r; }
    function sell(IERC20 t, uint256 v, uint256 min, uint256 deadline, address[] calldata path) external {
        t.safeTransferFrom(msg.sender, address(this), v);
        require(t.approve(address(router), v));
        router.swapExactTokensForTokens(v, %s, path, msg.sender, %s);
    }
}"""

VALUE_LOOP = """
contract Shop {
    mapping(uint256 => uint256) public price;
    mapping(uint256 => address) public holder;
    mapping(address => uint256) public credit;
    function list(uint256 id, uint256 p) external { require(holder[id] == address(0)); holder[id] = msg.sender; price[id] = p; }
    function buyMany(uint256[] calldata ids) external payable {
        uint256 spent;
        for (uint256 i; i < ids.length; ++i) { spent += price[ids[i]]; %s }
        require(spent <= msg.value);
    }
    function _buy(uint256 id) internal {
        %s
        address seller = holder[id];
        credit[seller] += price[id];
        holder[id] = msg.sender;
    }
    function cashOut() external { uint256 c = credit[msg.sender]; credit[msg.sender] = 0; payable(msg.sender).transfer(c); }
}"""

LOOP = """
contract Split {
    address[] public people;
    mapping(address => uint256) public due;
    function join() external { %s people.push(msg.sender); }
    function share() external payable {
        for (uint256 i; i < people.length; ++i) due[people[i]] += msg.value / people.length;
    }
}"""

ORIGIN = """
contract Wallet {
    address public immutable boss = msg.sender;
    receive() external payable {}
    function pay(address payable to, uint256 v) external { require(%s == boss); to.transfer(v); }
}"""

RANDOM = """
interface IVrf { function word(uint256 id) external view returns (uint256); }
contract Lottery {
    address[] public players;
    address public winner;
    IVrf public immutable vrf;
    constructor(IVrf v) { vrf = v; }
    function enter() external payable { require(msg.value == 1 ether && players.length < 100); players.push(msg.sender); }
    function draw() external { require(winner == address(0)); winner = players[%s %% players.length]; }
}"""

PAIR = """
contract Stake {
    using SafeERC20 for IERC20;
    IERC20 public immutable token;
    mapping(address => uint256) public staked;
    uint256 public totalStaked;
    constructor(IERC20 t) { token = t; }
    function stake(uint256 v) external { token.safeTransferFrom(msg.sender, address(this), v); staked[msg.sender] += v; totalStaked += v; }
    function leave(uint256 v) external { staked[msg.sender] -= v; totalStaked -= v; token.safeTransfer(msg.sender, v); }
    function emergencyLeave() external {
        uint256 v = staked[msg.sender];
        staked[msg.sender] = 0;
        %s
        token.safeTransfer(msg.sender, v);
    }
}"""

CALLBACK = """
interface ILender { function flashLoan(address r, address t, uint256 v, bytes calldata d) external; }
contract Borrower {
    using SafeERC20 for IERC20;
    ILender public immutable lender;
    constructor(ILender l) { lender = l; }
    function onFlashLoan(address initiator, IERC20 token, uint256 amount, uint256 fee, bytes calldata) external returns (bytes32) {
        %s
        token.safeTransfer(address(lender), amount + fee);
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }
}"""

FLASH = """
interface IReceiver { function execute() external payable; }
contract Lender is ReentrancyGuard {
    mapping(address => uint256) public balances;
    function deposit() external payable %s { balances[msg.sender] += msg.value; }
    function withdraw() external nonReentrant { uint256 v = balances[msg.sender]; balances[msg.sender] = 0; payable(msg.sender).transfer(v); }
    function flashLoan(uint256 v) external nonReentrant {
        uint256 before = address(this).balance;
        IReceiver(msg.sender).execute{value: v}();
        require(address(this).balance >= before);
    }
}"""

NFT = """
interface IERC721Receiver { function onERC721Received(address a, address b, uint256 c, bytes calldata d) external returns (bytes4); }
contract Nft {
    mapping(uint256 => address) public ownerOf;
    mapping(address => uint256) public minted;
    uint256 public nextId;
    function claim() external {
        require(minted[msg.sender] == 0);
        uint256 id = nextId;
        %s
        ownerOf[id] = msg.sender;
        require(IERC721Receiver(msg.sender).onERC721Received(msg.sender, address(0), id, "") == IERC721Receiver.onERC721Received.selector);
        %s
    }
}"""
DONE = "minted[msg.sender] = 1; nextId = id + 1;"

FEEDS = """
interface IFeed { function read() external view returns (uint256); }
contract Feeds is Ownable {
    mapping(address => IFeed) public feeds;
    constructor() Ownable(msg.sender) {}
    function setFeed(address t, IFeed f) external %s { feeds[t] = f; }
    function price(address t) external view returns (uint256) { return feeds[t].read(); }
}"""

BEHALF = """
contract Bank {
    using SafeERC20 for IERC20;
    IERC20 public immutable token;
    mapping(address => uint256) public balances;
    mapping(address => mapping(address => bool)) public operator;
    constructor(IERC20 t) { token = t; }
    function setOperator(address o, bool v) external { operator[msg.sender][o] = v; }
    function deposit(uint256 v) external { token.safeTransferFrom(msg.sender, address(this), v); balances[msg.sender] += v; }
    function withdraw(address from, address to, uint256 v) external {
        %s
        balances[from] -= v;
        token.safeTransfer(to, v);
    }
}"""

# expected kind, severity, vulnerable, fixed
PAIRS = {
    "reentrancy": ("reentrancy", "high", BANK % (CALL + " balances[msg.sender] = 0;"), BANK % ("balances[msg.sender] = 0; " + CALL)),
    "reentrancy-callback": ("reentrancy", "high", NFT % ("", DONE), NFT % (DONE, "")),
    "cross-function": ("cross-function-reentrancy", "medium", GUARDED % "", GUARDED % "nonReentrant"),
    "read-only": ("read-only-reentrancy", "medium", READ_ONLY % (PAY + " totalShares -= s;"), READ_ONLY % ("totalShares -= s; " + PAY)),
    "flash-deposit": ("flash-loan-accounting", "high", FLASH % "", FLASH % "nonReentrant"),
    "inconsistent-guard": ("inconsistent-guard", "high", GUARD % "", GUARD % "onlyOwner"),
    "role-setter": ("missing-access-control", "high", PRIV % "", PRIV % "onlyOwner"),
    "mint": ("missing-access-control", "high", MINT % "", MINT % "onlyOwner"),
    "drain": ("unprotected-withdrawal", "high", DRAIN % "", DRAIN % "onlyOwner"),
    "debit": ("arbitrary-from", "high", DEBIT % "", DEBIT % "if (from != msg.sender) allowance[from][msg.sender] -= v;"),
    "pull": ("arbitrary-from", "high", PULL % "from", PULL % "msg.sender"),
    "self-transfer": ("self-transfer", "high", SELF % "b + v", SELF % "balanceOf[to] + v"),
    "modifier": ("ineffective-modifier", "high", MODIFIER % "msg.sender == admin;", MODIFIER % "require(msg.sender == admin);"),
    "initializer": ("unprotected-initializer", "high", INIT % "require(!done);", INIT % "require(!done); done = true;"),
    "uups": ("unprotected-upgrade", "high", UUPS % "", UUPS % "onlyBoss"),
    "open-implementation": ("implementation-not-locked", "low", OPEN_IMPL % "", OPEN_IMPL % "constructor() { _disableInitializers(); }"),
    "proxy-state": ("upgradeable-state-init", "medium", OPEN_IMPL % "uint256 public cap = 5; constructor() { _disableInitializers(); }",
                    OPEN_IMPL % "uint256 public constant cap = 5; constructor() { _disableInitializers(); }"),
    "inflation": ("vault-inflation", "high", VAULT % "totalSupply == 0 ? v : v * totalSupply / totalAssets()", VAULT % "v * (totalSupply + 1e6) / (totalAssets() + 1)"),
    "rounding": ("rounding-direction", "medium", ROUND % "v * (supply + 1e6) / (pot + 1)", ROUND % "(v * (supply + 1e6) + (pot + 1) - 1) / (pot + 1)"),
    "spot": ("spot-price", "high", SPOT % "(uint112 a, uint112 b, ) = pair.getReserves(); return v * a / b;", SPOT % "return twap.consult(address(cash), v);"),
    "stale-oracle": ("oracle-validation", "medium", ORACLE % "require(answer > 0);", ORACLE % "require(answer > 0 && block.timestamp - updatedAt < 1 hours);"),
    "replay": ("signature-replay", "high", SIG % ("to, v, deadline, block.chainid, address(this)", GOOD_WHO), SIG % (GOOD_HASH, GOOD_WHO)),
    "replay-domain": ("signature-replay", "medium", SIG % ("to, v, deadline, nonces[to]++", GOOD_WHO), SIG % (GOOD_HASH, GOOD_WHO)),
    "ecrecover": ("ecrecover-zero", "low", SIG % (GOOD_HASH, "who == signer"), SIG % (GOOD_HASH, GOOD_WHO)),
    "malleable": ("signature-malleability", "medium", SIG_KEY % "keccak256(abi.encodePacked(r, s, a))", SIG_KEY % "h"),
    "call": ("arbitrary-call", "high", EXEC % ("", "call"), EXEC % ("require(allowed[target]);", "call")),
    "delegatecall": ("arbitrary-delegatecall", "high", EXEC % ("", "delegatecall"), EXEC % ("require(allowed[target]);", "delegatecall")),
    "return": ("unchecked-return", "medium", RETURN % "token.transferFrom(msg.sender, address(this), v)", RETURN % "require(token.transferFrom(msg.sender, address(this), v))"),
    "fee-token": ("fee-on-transfer", "medium", FEE % "IERC20(token).safeTransferFrom(msg.sender, address(this), v); held[token][msg.sender] += v;",
                  FEE % "uint256 b = IERC20(token).balanceOf(address(this)); IERC20(token).safeTransferFrom(msg.sender, address(this), v); "
                        "held[token][msg.sender] += IERC20(token).balanceOf(address(this)) - b;"),
    "div-mul": ("divide-before-multiply", "low", DIVMUL % "v / parts * days_", DIVMUL % "v * days_ / parts"),
    "downcast": ("unsafe-downcast", "medium", CAST % "", CAST % "require(v <= type(uint128).max);"),
    "slippage": ("missing-slippage", "medium", SWAP % ("0", "deadline"), SWAP % ("min", "deadline")),
    "deadline": ("missing-deadline", "low", SWAP % ("min", "block.timestamp"), SWAP % ("min", "deadline")),
    "value-loop": ("msg-value-reuse", "high", VALUE_LOOP % ("_buy(ids[i]);", "require(msg.value >= price[id]);"), VALUE_LOOP % ("_buy(ids[i]);", "")),
    "loop": ("unbounded-loop", "medium", LOOP % "", LOOP % "require(people.length < 50);"),
    "origin": ("tx-origin", "medium", ORIGIN % "tx.origin", ORIGIN % "msg.sender"),
    "random": ("weak-randomness", "medium", RANDOM % "uint256(keccak256(abi.encode(block.timestamp, block.prevrandao)))", RANDOM % "vrf.word(1)"),
    "feed-setter": ("missing-access-control", "high", FEEDS % "", FEEDS % "onlyOwner"),
    "on-behalf": ("unprotected-withdrawal", "high", BEHALF % "", BEHALF % "require(from == msg.sender || operator[from][msg.sender]);"),
    "asymmetry": ("accounting-asymmetry", "medium", PAIR % "", PAIR % "totalStaked -= v;"),
    "callback": ("unprotected-callback", "medium", CALLBACK % "", CALLBACK % "require(msg.sender == address(lender) && initiator == address(this));"),
}


@pytest.mark.parametrize("name", PAIRS)
def test_vulnerable_and_fixed_twin(name):
    kind, severity, bad, good = PAIRS[name]
    hits = [f for f in audit(HEAD + bad).findings if f.check_id == "contract." + kind]
    assert hits and hits[0].severity == severity and hits[0].confidence != "confirmed"
    assert hits[0].url.startswith("file://input.sol#L") and hits[0].evidence and hits[0].remediation and hits[0].detail["code"]
    assert [(f.check_id, f.evidence) for f in audit(HEAD + good).findings] == []


CLEAN = {
    "contracts/Token.sol": """// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import {Ownable} from "./access/Ownable.sol";
import "./interfaces/IERC20.sol";
contract Token is IERC20, Ownable {
    string public name = "Token";
    uint256 public override totalSupply;
    mapping(address => uint256) public override balanceOf;
    mapping(address => mapping(address => uint256)) public override allowance;
    mapping(address => uint256) public nonces;
    bytes32 private constant TYPE = keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
    constructor() Ownable(msg.sender) {}
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(keccak256("EIP712Domain(uint256 chainId,address verifyingContract)"), block.chainid, address(this)));
    }
    function transfer(address to, uint256 v) external override returns (bool) { _move(msg.sender, to, v); return true; }
    function approve(address s, uint256 v) external override returns (bool) { _approve(msg.sender, s, v); return true; }
    function transferFrom(address from, address to, uint256 v) external override returns (bool) {
        uint256 a = allowance[from][msg.sender];
        if (a != type(uint256).max) _approve(from, msg.sender, a - v);
        _move(from, to, v);
        return true;
    }
    function permit(address o, address s, uint256 v, uint256 deadline, uint8 a, bytes32 r, bytes32 b) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 h = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(TYPE, o, s, v, nonces[o]++, deadline))));
        address who = ecrecover(h, a, r, b);
        require(who != address(0) && who == o, "bad signature");
        _approve(o, s, v);
    }
    function mint(address to, uint256 v) external onlyOwner { totalSupply += v; balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function burn(uint256 v) external { balanceOf[msg.sender] -= v; totalSupply -= v; emit Transfer(msg.sender, address(0), v); }
    function _move(address from, address to, uint256 v) internal {
        require(to != address(0));
        balanceOf[from] -= v;
        unchecked { balanceOf[to] += v; }
        emit Transfer(from, to, v);
    }
    function _approve(address o, address s, uint256 v) internal { allowance[o][s] = v; emit Approval(o, s, v); }
}
""",
    "contracts/access/Ownable.sol": """pragma solidity ^0.8.20;
abstract contract Ownable {
    address private _owner;
    address private _next;
    event OwnershipTransferred(address indexed a, address indexed b);
    error Unauthorized(address who);
    constructor(address o) { _transfer(o); }
    modifier onlyOwner() { _checkOwner(); _; }
    function owner() public view virtual returns (address) { return _owner; }
    function _checkOwner() internal view virtual { if (owner() != _msgSender()) revert Unauthorized(_msgSender()); }
    function _msgSender() internal view virtual returns (address) { return msg.sender; }
    function offer(address o) external onlyOwner { require(o != address(0)); _next = o; emit OwnershipTransferred(_owner, o); }
    function accept() external { require(_next == _msgSender()); _transfer(_next); }
    function renounce() external onlyOwner { _transfer(address(0)); }
    function _transfer(address o) internal { emit OwnershipTransferred(_owner, o); _owner = o; delete _next; }
}
""",
    "contracts/interfaces/IERC20.sol": """pragma solidity ^0.8.20;
interface IERC20 {
    event Transfer(address indexed a, address indexed b, uint256 v);
    event Approval(address indexed a, address indexed b, uint256 v);
    function totalSupply() external view returns (uint256);
    function balanceOf(address a) external view returns (uint256);
    function allowance(address a, address b) external view returns (uint256);
    function transfer(address to, uint256 v) external returns (bool);
    function transferFrom(address f, address t, uint256 v) external returns (bool);
    function approve(address s, uint256 v) external returns (bool);
}
""",
    "contracts/Vault.sol": """pragma solidity ^0.8.20;
import {IERC20} from "./interfaces/IERC20.sol";
library Math {
    enum Rounding { Floor, Ceil }
    function mulDiv(uint256 a, uint256 b, uint256 c, Rounding r) internal pure returns (uint256 z) {
        z = a * b / c;
        if (r == Rounding.Ceil && mulmod(a, b, c) > 0) z += 1;
    }
}
library SafeERC20 {
    error Failed();
    function safeTransfer(IERC20 t, address to, uint256 v) internal { _call(t, abi.encodeCall(t.transfer, (to, v))); }
    function safeTransferFrom(IERC20 t, address f, address to, uint256 v) internal { _call(t, abi.encodeCall(t.transferFrom, (f, to, v))); }
    function _call(IERC20 t, bytes memory data) private {
        (bool ok, bytes memory ret) = address(t).call(data);
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert Failed();
    }
}
contract Vault {
    using Math for uint256;
    using SafeERC20 for IERC20;
    IERC20 private immutable _asset;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    event Deposit(address indexed by, address indexed owner, uint256 assets, uint256 shares);
    event Withdraw(address indexed by, address indexed to, address indexed owner, uint256 assets, uint256 shares);
    constructor(IERC20 a) { _asset = a; }
    function asset() public view returns (address) { return address(_asset); }
    function totalAssets() public view returns (uint256) { return _asset.balanceOf(address(this)); }
    function previewDeposit(uint256 v) public view returns (uint256) { return _shares(v, Math.Rounding.Floor); }
    function previewMint(uint256 s) public view returns (uint256) { return _assets(s, Math.Rounding.Ceil); }
    function previewWithdraw(uint256 v) public view returns (uint256) { return _shares(v, Math.Rounding.Ceil); }
    function previewRedeem(uint256 s) public view returns (uint256) { return _assets(s, Math.Rounding.Floor); }
    function deposit(uint256 v, address to) external returns (uint256 s) { s = previewDeposit(v); _in(msg.sender, to, v, s); }
    function mint(uint256 s, address to) external returns (uint256 v) { v = previewMint(s); _in(msg.sender, to, v, s); }
    function withdraw(uint256 v, address to, address from) external returns (uint256 s) { s = previewWithdraw(v); _out(msg.sender, to, from, v, s); }
    function redeem(uint256 s, address to, address from) external returns (uint256 v) { v = previewRedeem(s); _out(msg.sender, to, from, v, s); }
    function approve(address s, uint256 v) external returns (bool) { allowance[msg.sender][s] = v; return true; }
    function _shares(uint256 v, Math.Rounding r) internal view returns (uint256) { return v.mulDiv(totalSupply + 10 ** _offset(), totalAssets() + 1, r); }
    function _assets(uint256 s, Math.Rounding r) internal view returns (uint256) { return s.mulDiv(totalAssets() + 1, totalSupply + 10 ** _offset(), r); }
    function _offset() internal view virtual returns (uint8) { return 0; }
    function _in(address by, address to, uint256 v, uint256 s) internal {
        _asset.safeTransferFrom(by, address(this), v);
        totalSupply += s;
        balanceOf[to] += s;
        emit Deposit(by, to, v, s);
    }
    function _out(address by, address to, address from, uint256 v, uint256 s) internal {
        if (by != from) allowance[from][by] -= s;
        balanceOf[from] -= s;
        totalSupply -= s;
        _asset.safeTransfer(to, v);
        emit Withdraw(by, to, from, v, s);
    }
}
""",
}


def concat(files):
    return "\n".join(f"// File: {name}\n{text}" for name, text in files.items())


def test_clean_token_and_vault_have_no_findings():
    r = audit(concat(CLEAN))
    assert [(f.check_id, f.url, f.evidence) for f in r.findings] == []
    assert [c["name"] for c in r.data["contracts"]] == ["Token", "Vault"]          # Ownable is analysed through Token
    rows = {(x["contract"], x["function"]): x for x in r.data["entry_points"]}
    assert rows["Token", "mint(address,uint256)"]["who"] == "_owner"
    assert rows["Token", "accept()"]["who"] == "_next" and rows["Token", "accept()"]["file"] == "contracts/access/Ownable.sol"
    assert rows["Token", "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"]["who"] == "anyone with a valid signature"
    assert rows["Vault", "deposit(uint256,address)"]["value"] == ["pulls _asset"]
    assert {x["role"]: x["set_by"] for x in r.data["roles"]}["_owner"] == ["accept", "renounce"]


def test_bug_across_files_imports_and_inheritance():
    files = dict(CLEAN)
    files["contracts/Child.sol"] = """pragma solidity ^0.8.20;
import "./Token.sol";
contract Child is Token {
    function _checkOwner() internal view override {}
}
"""
    hits = {(f.check_id, f.detail["file"]) for f in audit(concat(files)).findings}
    assert ("contract.missing-access-control", "contracts/Token.sol") in hits       # mint() lost its check in the child
    assert ("contract.ineffective-modifier", "contracts/access/Ownable.sol") in hits


def test_input_formats_give_the_same_result():
    bad = {"src/Bank.sol": HEAD + PAIRS["reentrancy"][2]}
    std = json.dumps({"language": "Solidity", "sources": {k: {"content": v} for k, v in bad.items()}, "settings": {}})
    answer = json.dumps({"status": "1", "result": [{"ContractName": "Bank", "SourceCode": "{" + std + "}"}]})
    for text in (concat(bad), std, "{" + std + "}", answer):
        assert [f.url for f in audit(text).findings] == ["file://src/Bank.sol#L" + audit(text).findings[0].url.rsplit("L")[-1]], text[:40]
    flat = json.dumps({"status": "1", "result": [{"ContractName": "Bank", "SourceCode": bad["src/Bank.sol"]}]})
    assert audit(flat).findings[0].url.startswith("file://Bank.sol#L")
    for text in ("{not json", '{"sources": {}}', "", "   "):
        with pytest.raises(SourceError):
            audit(text)


def test_folder_mode_skips_libraries_and_tests_but_follows_imports(tmp_path):
    for name, text in CLEAN.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    lib = tmp_path / "lib/oz/contracts/Auth.sol"
    lib.parent.mkdir(parents=True)
    lib.write_text("pragma solidity ^0.8.0; abstract contract Auth { address internal boss = msg.sender; modifier restrictedTo() { require(tx.origin == boss); _; } }")
    (tmp_path / "lib/oz/contracts/Unused.sol").write_text("contract Unused { function x() external { selfdestruct(payable(msg.sender)); } }")
    (tmp_path / "remappings.txt").write_text("@oz/=lib/oz/contracts/\n")
    (tmp_path / "contracts/Fee.sol").write_text(
        'import "@oz/Auth.sol"; import "@gone/X.sol"; contract Fee is Auth { uint256 public fee; function setFee(uint256 f) external restrictedTo { fee = f; } }')
    (tmp_path / "test").mkdir()
    (tmp_path / "test/Evil.t.sol").write_text("contract Evil { function x() external { selfdestruct(payable(msg.sender)); } }")
    r = tool.run(None, coerce_params(tool, {"path": str(tmp_path)}))
    names = {f["path"]: f["analysed"] for f in r.data["files"]}
    assert names["lib/oz/contracts/Auth.sol"] is False and "lib/oz/contracts/Unused.sol" not in names and "test/Evil.t.sol" not in names
    assert any("@gone/X.sol" in n for n in r.data["notes"])
    assert [(f.check_id, f.detail["file"]) for f in r.findings] == []                # the tx.origin check sits in the library
    everything = tool.run(None, coerce_params(tool, {"path": str(tmp_path), "everything": True}))
    assert {"contract.selfdestruct", "contract.tx-origin"} <= {f.check_id for f in everything.findings}
    one = tool.run(None, coerce_params(tool, {"path": str(tmp_path / "contracts/Fee.sol")}))
    assert [c["name"] for c in one.data["contracts"]] == ["Fee"]
    with pytest.raises(SourceError):
        tool.run(None, coerce_params(tool, {"path": str(tmp_path / "nothing")}))


def test_audit_aids():
    r = audit(HEAD + PAIRS["asymmetry"][2], invariants=True)
    matrix = r.data["write_matrix"]["Stake"]
    assert matrix["totalStaked"] == {"stake": "+=", "leave": "-="} and set(matrix["staked"]) == {"stake", "leave", "emergencyLeave"}
    assert {"target": "token", "control": "fixed at deployment"}.items() <= r.data["trust"][0].items()
    graph = r.data["call_graph_mermaid"]
    assert graph.startswith("flowchart LR") and '"Stake.stake"' in graph and "IERC20.transferFrom (external)" in graph
    test = r.data["invariant_tests"]["Stake"]
    assert "SKELETON" in test and "TODO" in test and "function emergencyLeave(uint256 seed_) external asActor(seed_)" in test
    assert "sum += target.staked(handler.actors(i))" in test and "assertEq(sum, target.totalStaked()" in test
    assert "IERC20Like(address(target.token())).balanceOf(address(target)), target.totalStaked()" in test
    assert test.count("{") == test.count("}") and test.count("(") == test.count(")")
    vault = audit(concat(CLEAN), invariants=True, contracts=["Vault", "Token"]).data["invariant_tests"]
    assert "invariant_share_price_never_falls" in vault["Vault"] and "initial__owner = target.owner()" in vault["Token"]
    assert "invariant_tests" not in audit(HEAD + PAIRS["asymmetry"][2]).data


def test_info_bucket_is_opt_in_and_contract_filter():
    src = HEAD + PRIV % "onlyOwner"
    assert audit(src).findings == [] and "lint" not in audit(src).data
    r = audit(src, info=True)
    assert {"contract.missing-event", "contract.zero-address"} <= {f.check_id for f in r.findings} and r.data["lint"]
    assert all(f.severity == "info" for f in r.findings)
    two = HEAD + PAIRS["reentrancy"][2] + DRAIN % ""
    assert {f.detail["function"].split(".")[0] for f in audit(two, contracts=["Till"]).findings} == {"Till"}
    with pytest.raises(ValueError, match="no such contract"):
        audit(two, contracts=["Nope"])


def test_findings_survive_the_engine_merge():
    src = HEAD + PAIRS["reentrancy"][2] + (BANK % (CALL + " balances[msg.sender] = 0;")).replace("Bank", "Bank2")
    r = audit(src)
    assert len(r.findings) == 2 == len(merge_findings(r.findings))


def test_partial_source_judges_missing_helpers_by_name():
    src = """import "@openzeppelin/contracts/access/Ownable.sol"; import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
    contract Art is ERC721, Ownable, ReentrancyGuard { uint256 public next; string public base;
      constructor() ERC721("A", "A") {}
      function setBase(string calldata b) external onlyOwner { base = b; }
      function claim() external %s { uint256 id = next; _safeMint(msg.sender, id); next = id + 1; }
      function burn(uint256 id) external { require(_isApprovedOrOwner(msg.sender, id)); _burn(id); } }"""
    assert [f.check_id for f in audit(src % "").findings] == ["contract.reentrancy"]
    r = audit(src % "nonReentrant")
    assert r.findings == [] and r.data["trust"][-1]["type"] == "source not provided"


@pytest.mark.parametrize("src", [
    "contract A { function f( external { } }", "contract A is B, A { uint x; }", "contract A is A {}", "}{)(", "contract {", "\x00\xff" * 50,
    "contract A { function f() external { " + "if (x) { " * 300 + "}" * 300 + " } }",
    "contract A { function f(uint a) external { a = " + "(" * 2000 + "a" + ")" * 2000 + "; } }",
    "contract A { function f(uint a) external { a = a" + " + a" * 3000 + "; } }",
    "contract A { " + "".join(f"function f{i}(uint a) public {{ f{i + 1}(a); f{i + 1}(a); }} " for i in range(12)) + "}",
    "contract A { function f() external { assembly { let x := add(1, } } }", "function free(uint a) returns (uint) { return free(a); }",
])
def test_hostile_source_does_not_break_the_tool(src):
    r = audit(src, invariants=True, info=True)
    assert isinstance(r.data["entry_points"], list)


def test_project_linearisation_and_same_name_contracts():
    p = Project(split_sources("""contract A { } contract B is A { } contract C is A { } contract D is B, C { }"""))
    assert [c.name for c in p.by_name["D"][0].linear] == ["D", "C", "B", "A"]
    p = Project({"a/X.sol": "contract X { uint a; }", "b/X.sol": "contract X { uint b; }", "b/Y.sol": 'import "./X.sol"; contract Y is X {}'})
    assert p.by_name["Y"][0].bases[0].unit.name == "b/X.sol"


def test_command_line(tmp_path, monkeypatch, capsys):
    from raven.active import cli, registry
    monkeypatch.setattr(registry, "TOOL_MODULES", ("contract",))
    src = tmp_path / "Bank.sol"
    src.write_text(HEAD + PAIRS["reentrancy"][2])
    out = tmp_path / "out.json"
    args = cli.parser().parse_args(["contract", "--files", str(src), "--invariants", "--json", str(out)])
    assert cli.run_parsed(args) == 1                                       # needs no --scope
    assert "reentrancy" in json.loads(out.read_text())["findings"][0]["check_id"] and "HIGH" in capsys.readouterr().out


@pytest.mark.parametrize("kind,src", [
    ("selfdestruct", "contract A { function end() external { selfdestruct(payable(msg.sender)); } }"),
    ("shadowed-state", "contract P { address owner; function a() external { owner = msg.sender; } } contract Q is P { address owner; function b() external view returns (address) { return owner; } }"),
    ("msg-value-reuse", """contract M { mapping(address => uint256) public bal; function put() external payable { bal[msg.sender] += msg.value; }
        function multicall(bytes[] calldata d) external payable { for (uint256 i; i < d.length; ++i) { (bool ok, ) = address(this).delegatecall(d[i]); require(ok); } } }"""),
    ("read-only-reentrancy", """interface ICurve { function get_virtual_price() external view returns (uint256); }
        contract L { ICurve public immutable pool; constructor(ICurve p) { pool = p; }
        function value(uint256 v) external view returns (uint256) { return v * pool.get_virtual_price() / 1e18; } }"""),
    ("storage-layout", """abstract contract Initializable { bool done; uint256[49] private __gap; modifier initializer() { require(!done); done = true; _; } function _disableInitializers() internal { done = true; } }
        abstract contract Roles is Initializable { uint256 public level; uint256[49] private __gapRoles; }
        abstract contract Fees is Initializable { uint256 public fee; }
        contract App is Roles, Fees { uint256 public x; constructor() { _disableInitializers(); } function initialize(uint256 v) external initializer { x = v; } }"""),
])
def test_remaining_detectors(kind, src):
    assert kind in kinds(src)


# ── old compilers and the patterns real audits run into (each row: kind, vulnerable, fixed twin) ─────────────────

def hits(src, **params):
    return [(f.check_id[len("contract."):], f.severity, f.detail["function"] if "function" in f.detail else f.param) for f in audit(src, **params).findings]


OLD = "pragma solidity ^0.4.18;\n"
OLD_BANK = OLD + """contract Bank { mapping(address => uint) bal; address owner; function Bank() { owner = msg.sender; }
  function put() payable { bal[msg.sender] += msg.value; }
  function get(uint v) { %s } }"""
NEW = "pragma solidity ^0.8.20;\n"

TWINS = [
    ("reentrancy", OLD_BANK % "require(bal[msg.sender] >= v); if (msg.sender.call.value(v)()) { bal[msg.sender] -= v; }",
     OLD_BANK % "require(bal[msg.sender] >= v); bal[msg.sender] -= v; if (!msg.sender.call.value(v)()) throw;"),
    ("reentrancy", OLD_BANK % "require(bal[msg.sender] >= v); if (msg.sender.call.value(v).gas(90000)()) { bal[msg.sender] -= v; }",
     OLD_BANK % "require(bal[msg.sender] >= v); bal[msg.sender] -= v; msg.sender.transfer(v);"),
    ("reentrancy", OLD + """contract B { struct A { uint amount; } mapping(address => A) acc; function put() payable { var a = acc[msg.sender]; a.amount += msg.value; }
       function get(uint v) { A a = acc[msg.sender]; require(a.amount >= v); if (msg.sender.call.value(v)()) a.amount -= v; } }""",
     OLD + """contract B { struct A { uint amount; } mapping(address => A) acc; function put() payable { var a = acc[msg.sender]; a.amount += msg.value; }
       function get(uint v) { A a = acc[msg.sender]; require(a.amount >= v); a.amount -= v; msg.sender.transfer(v); } }"""),
    ("unchecked-return", OLD_BANK % "require(bal[msg.sender] >= v); bal[msg.sender] -= v; msg.sender.call.value(v)();",
     OLD_BANK % "require(bal[msg.sender] >= v); bal[msg.sender] -= v; require(msg.sender.call.value(v)());"),
    ("integer-overflow", OLD_BANK % "require(bal[msg.sender] - v >= 0); bal[msg.sender] -= v; msg.sender.transfer(v);",
     OLD_BANK % "require(bal[msg.sender] >= v); bal[msg.sender] -= v; msg.sender.transfer(v);"),
    ("integer-overflow", OLD_BANK % "require(v >= bal[msg.sender]); bal[msg.sender] -= v; msg.sender.transfer(v);",
     NEW + "contract B { mapping(address => uint) bal; function get(uint v) external { require(v >= bal[msg.sender]); bal[msg.sender] -= v; payable(msg.sender).transfer(v); } }"),
    ("integer-overflow", OLD + "contract T { mapping(address => uint) bal; function buy(uint n) payable { require(msg.value == n * 1 ether); bal[msg.sender] += n; } }",
     OLD + """library SafeMath { function mul(uint a, uint b) internal returns (uint) { uint c = a * b; assert(a == 0 || c / a == b); return c; } }
       contract T { using SafeMath for uint; mapping(address => uint) bal; function buy(uint n) payable { require(msg.value == n.mul(1 ether)); bal[msg.sender] += n; } }"""),
    ("integer-overflow", NEW + "contract T { mapping(address => uint) public bal; function burn(uint v) external { unchecked { bal[msg.sender] -= v; } } }",
     NEW + "contract T { mapping(address => uint) public bal; function send(address to, uint v) external { bal[msg.sender] -= v; unchecked { bal[to] += v; } } }"),
    ("storage-pointer", OLD + "contract R { bool unlocked; struct N { bytes32 a; address b; } mapping(bytes32 => N) m; function reg(bytes32 a) { N n; n.a = a; m[a] = n; } }",
     OLD + "contract R { bool unlocked; struct N { bytes32 a; address b; } mapping(bytes32 => N) m; function reg(bytes32 a) { N memory n; n.a = a; m[a] = n; } }"),
    ("storage-write", OLD + "contract R { uint[] a; function pop() { require(0 <= a.length); a.length--; } function set(uint i, uint v) { require(i < a.length); a[i] = v; } }",
     OLD + "contract R { uint[] a; function pop() { require(a.length > 0); a.length--; } function set(uint i, uint v) { require(i < a.length); a[i] = v; } }"),
    ("missing-debit", OLD_BANK.replace("function get(uint v)", "function refund() { msg.sender.transfer(bal[msg.sender]); } function get(uint v)")
     % "require(bal[msg.sender] >= v); bal[msg.sender] -= v; msg.sender.transfer(v);", OLD_BANK % "uint x = bal[msg.sender]; bal[msg.sender] = 0; msg.sender.transfer(x);"),
    ("push-payment", OLD + "contract K { address king; uint bid; function f() payable { require(msg.value > bid); king.transfer(bid); king = msg.sender; bid = msg.value; } }",
     OLD + "contract K { address king; uint bid; mapping(address => uint) owed; function f() payable { require(msg.value > bid); owed[king] += bid; king = msg.sender; bid = msg.value; } }"),
    ("weak-randomness", OLD + "contract L { function () payable { require(msg.value == 1 ether); if (now % 15 == 0) msg.sender.transfer(this.balance); } }",
     OLD + "contract L { uint public day; function roll() { day = now / 1 days; uint x = now % 1 days; day += x; } }"),
    ("weak-randomness", OLD + """contract G { uint8 answer; function G() payable { answer = uint8(keccak256(block.blockhash(block.number - 1), now)); }
       function guess(uint8 n) payable { if (n == answer) msg.sender.transfer(2 ether); } }""",
     OLD + "contract G { uint8 answer; address o; function G(uint8 a) payable { answer = a; } function guess(uint8 n) payable { if (n == answer) msg.sender.transfer(2 ether); } }"),
    ("missing-access-control", OLD + "contract Old { address owner; modifier own { if (msg.sender == owner) _; } function OId() { owner = msg.sender; } function end() own { owner.transfer(this.balance); } }",
     OLD + "contract Old { address owner; modifier own { if (msg.sender == owner) _; } function Old() { owner = msg.sender; } function set(address o) own { owner = o; } }"),
    ("unprotected-initializer", OLD + "contract W { address owner; function initWallet(address o) { owner = o; } }",
     OLD + "contract W { address owner; modifier fresh { if (owner > 0) throw; _; } function initWallet(address o) fresh { owner = o; } }"),
    ("unbounded-loop", OLD + "contract C { address[] who; function join() { who.push(msg.sender); } function reset() { who = new address[](0); } }",
     OLD + "contract C { address[] who; function join() { require(who.length < 50); who.push(msg.sender); } function reset() { who = new address[](0); } }"),
    ("strict-balance", HEAD + "contract V { IERC20 a; uint total; function put(uint v) external { a.transferFrom(msg.sender, address(this), v); total += v; } function loan() external { require(a.balanceOf(address(this)) == total); } }",
     HEAD + """contract V { IERC20 a; uint total; function put(uint v) external { uint b = a.balanceOf(address(this)); a.transferFrom(msg.sender, address(this), v);
       require(a.balanceOf(address(this)) - b == v + total - total); total += v; } }"""),
    ("flash-vote", "interface IVotes { function getVotes(address a) external view returns (uint); function getPastVotes(address a, uint t) external view returns (uint); }\n"
     "contract G { IVotes t; uint n; function propose() external { require(t.getVotes(msg.sender) > 100); n++; } }",
     "interface IVotes { function getVotes(address a) external view returns (uint); function getPastVotes(address a, uint t) external view returns (uint); }\n"
     "contract G { IVotes t; uint n; function propose() external { require(t.getPastVotes(msg.sender, block.timestamp - 1) > 100); n++; } }"),
]


@pytest.mark.parametrize("n", range(len(TWINS)), ids=[f"{k}-{i}" for i, (k, _, _) in enumerate(TWINS)])
def test_old_and_common_patterns(n):
    kind, bad, good = TWINS[n]
    assert kind in {h[0] for h in hits(bad)}
    assert kind not in {h[0] for h in hits(good)}


CROSS = """interface IM { function xDomainMessageSender() external view returns (address); } contract R { IM m; address admin; address public to;
  modifier onlyAdmin() { _requireAdminSender(); _; } function _requireAdminSender() internal view { if (m.xDomainMessageSender() != admin) revert(); }
  function set(address t) external onlyAdmin { to = t; } function setAdmin(address a) external onlyAdmin { admin = a; } }"""
FLAG = """contract R { address parent; bool inside; address public to; modifier onlyAdmin() { if (!inside) revert(); _; }
  function relay(bytes calldata d) external { require(msg.sender == parent); inside = true; (bool ok, ) = address(this).delegatecall(d); require(ok); inside = false; }
  function set(address t) external onlyAdmin { to = t; } function setParent(address p) external onlyAdmin { parent = p; } }"""
TIMELOCK = """contract R { mapping(bytes => uint) executableAt; address curator; address public to;
  function submit(bytes calldata d) external { require(msg.sender == curator); executableAt[d] = block.timestamp + 1 days; }
  function timelocked() internal { require(executableAt[msg.data] != 0); require(block.timestamp >= executableAt[msg.data]); executableAt[msg.data] = 0; }
  function setCurator(address c) external { timelocked(); curator = c; } function set(address t) external { timelocked(); to = t; } }"""
REVERT = """library Fail { function with(bytes4 s) internal pure { assembly { mstore(0, s) revert(0, 4) } } }
  contract R { address owner; address public to; error No(); constructor() { owner = msg.sender; } modifier onlyOwner() { if (msg.sender != owner) Fail.with(No.selector); _; }
  function set(address t) external onlyOwner { to = t; } function setOwner(address o) external onlyOwner { owner = o; } }"""
SIGNERS = """contract R { mapping(address => address) owners; uint nonce; function fail() internal pure { revert("no"); }
  function add(address o) external { if (msg.sender != address(this)) fail(); owners[o] = o; }
  function exec(address to, bytes calldata data, uint8 v, bytes32 r, bytes32 s) external { bytes32 h = keccak256(abi.encode(block.chainid, address(this), to, data, nonce++));
    address who = ecrecover(h, v, r, s); if (owners[who] == address(0) || who == address(0)) fail(); (bool ok, ) = to.call(data); require(ok); } }"""
SESSION = """library Delta { function slot(address a, address c) internal pure returns (bytes32 h) { assembly { mstore(0, a) mstore(32, c) h := keccak256(0, 64) } }
  function add(address a, address c, int256 d) internal { bytes32 h = slot(a, c); int256 p; assembly { p := tload(h) } p = p + d; assembly { tstore(h, p) } } }
  contract R { function take(address c, address to, uint256 v) external { Delta.add(msg.sender, c, -int256(v)); IERC20(c).transfer(to, v); } }"""
VIRTUAL = """abstract contract ERC { uint256 public totalSupply; mapping(address => uint256) public balanceOf; function _mint(address a, uint256 v) internal { balanceOf[a] += v; totalSupply += v; } }
  contract R is ERC { IERC20 asset; uint256 constant OFF = 1; function totalAssets() public view returns (uint256) { return asset.balanceOf(address(this)) * OFF; }
  function deposit(uint256 v) external { uint256 s = v * (totalSupply + 1) / (totalAssets() + 1); require(asset.transferFrom(msg.sender, address(this), v)); _mint(msg.sender, s); } }"""
VALUE_TYPE = """type Id is bytes32; struct Key { address hooks; uint24 fee; } using IdLib for Key global; library IdLib { function toId(Key memory k) internal pure returns (Id) { return Id.wrap(keccak256(abi.encode(k))); } }
  interface IHook { function before(Key calldata k) external; } contract R { bool on; mapping(Id => uint256) pools; address owner; modifier lock() { require(!on); on = true; _; on = false; }
  function swap(Key calldata k, uint256 v) external lock { uint256 p = pools[k.toId()]; IHook(k.hooks).before(k); pools[k.toId()] = p + v; }
  function price(Key calldata k) external { require(msg.sender == owner); pools[k.toId()] = 0; } function bump(Key calldata k) external { require(pools[k.toId()] > 0); pools[k.toId()] += 1; } }"""


STATES = """contract R { enum S { New, Open, Closed } S state; address owner; address public to; modifier step(S a, S b) { require(state == a); _; state = b; }
  function init(address o) external step(S.New, S.Open) { owner = o; } function set(address t) external { require(msg.sender == owner); to = t; } function close() external step(S.Open, S.Closed) {} }"""
CLAMP = """contract R { mapping(uint => uint) tab; function take(uint id, uint amt) external { uint t = tab[id]; uint owe = amt; if (owe > t) { owe = t; } unchecked { tab[id] = t - owe; } } }"""
NAMED = """interface IReg { function getString(bytes32 k) external view returns (string memory); } contract R { IReg reg; uint public n; function nameOf(address a) internal view returns (string memory) { return reg.getString(keccak256(abi.encode("name", a))); }
  modifier onlyDAOContract(string memory d) { require(keccak256(abi.encodePacked(nameOf(msg.sender))) == keccak256(abi.encodePacked(d))); _; } function add(string memory d) external onlyDAOContract(d) { n++; } }"""


@pytest.mark.parametrize("src", [CROSS, FLAG, TIMELOCK, REVERT, SIGNERS, SESSION, VIRTUAL, VALUE_TYPE, STATES, CLAMP, NAMED],
                         ids=["cross-domain-sender", "call-flag", "timelock-msg.data", "assembly-revert", "recovered-signer", "transient-delta", "virtual-shares", "value-type-pool-id", "state-machine", "clamped",
                              "registered-caller"])
def test_real_protocol_patterns_are_not_reported(src):
    assert not [h for h in hits(HEAD + src) if h[1] in ("high", "medium")]


def test_the_same_patterns_without_the_protection_are_reported():
    for src, old, new in ((CROSS, "if (m.xDomainMessageSender() != admin) revert();", "m.xDomainMessageSender();"), (FLAG, "if (!inside) revert();", ""),
                          (TIMELOCK, "{ timelocked(); curator = c; }", "{ curator = c; }"), (REVERT, "if (msg.sender != owner) Fail.with(No.selector);", ""),
                          (SIGNERS, "owners[who] == address(0) || ", ""), (SESSION, "Delta.add(msg.sender, c, -int256(v)); ", ""), (STATES, "step(S.New, S.Open) {", "{"), (CLAMP, "if (owe > t) { owe = t; }", ""),
                          (NAMED, "require(keccak256(abi.encodePacked(nameOf(msg.sender))) == keccak256(abi.encodePacked(d)));", ""), (VIRTUAL, "(totalSupply + 1) / (totalAssets() + 1)", "totalSupply / totalAssets()")):
        assert old in src
        assert any(h[1] in ("high", "medium") for h in hits(HEAD + src.replace(old, new))), old


def test_a_bool_lock_is_not_taken_for_a_one_time_initializer():
    src = HEAD + """contract B { bool locked; address public feed; address owner; modifier guard() { require(!locked); locked = true; _; locked = false; }
        function setFeed(address f) external guard { feed = f; } function setOwner(address o) external { require(msg.sender == owner); owner = o; }
        function pay() external view returns (uint256) { return IERC20(feed).totalSupply(); } }"""
    assert ("missing-access-control", "high", "B.setFeed") in hits(src)


def test_tables_for_old_and_modern_code():
    r = audit(HEAD + """uint256 constant CAP = 5 * 1e18;
        contract M { struct Market { uint128 supply; uint128 debt; uint128 shares; } mapping(bytes32 => Market) public market; mapping(bytes32 => mapping(address => uint256)) public shareOf;
        address public guardian; address next; uint256 validAt; IERC20 token; address owner;
        function propose(address g) external { require(msg.sender == owner); next = g; validAt = block.timestamp + 1 days; }
        modifier afterTimelock() { require(block.timestamp >= validAt); _; }
        function accept() external afterTimelock { guardian = next; } function halt() external { require(msg.sender == guardian); validAt = CAP; }
        function supply(bytes32 id, uint128 v) external { uint128 s = v * market[id].shares / market[id].supply; market[id].shares += s; shareOf[id][msg.sender] += s; market[id].supply += v; }
        function exit(bytes32 id, uint128 s) external { shareOf[id][msg.sender] -= s; market[id].shares -= s; market[id].supply -= s; require(market[id].debt <= market[id].supply); }
        function borrow(bytes32 id, uint128 v) external { market[id].debt += v; require(market[id].debt <= market[id].supply); } }""", contracts="M", invariants=True)
    rows = {e["function"].split("(")[0]: e for e in r.data["entry_points"]}
    assert rows["accept"]["who"] == "anyone, within a stored time limit" and not rows["accept"]["reentrancy_guard"] and rows["propose"]["who"] == "owner"
    role = next(x for x in r.data["roles"] if x["role"] == "guardian")
    assert role["set_by"] == ["accept (anyone, within a stored time limit)"]
    text = r.data["invariant_tests"]["M"]
    assert "sum_shareOf_equals_market.shares" in text and "market.debt_at_most_market.supply" in text and "sum_shareOf_equals_market.supply" not in text
    assert not [n for n in r.data["trust"] if n["type"] == "source not provided"]


@pytest.mark.parametrize("pragma,body,top", [("^0.4.18", "", (0, 4)), (">=0.6.0 <0.8.0", "", (0, 7)), ("^0.8.0", "", (0, 8)), (">=0.5.0", "", (9, 0)), ("", "throw ;", (0, 4)),
                                             ("^0.6.0 || ^0.8.0", "", (0, 8)), ("0.7.6", "", (0, 7)), ("<=0.8.20", "", (0, 8))])
def test_newest_compiler(pragma, body, top):
    from raven.active.web3.project import newest_compiler
    assert newest_compiler(pragma, ["", *body.split(), ""]) == top
