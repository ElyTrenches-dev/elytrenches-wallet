// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {ElyTradeExecutor, PoolKey} from "../src/ElyTradeExecutor.sol";
import {ElysiumAllowlist} from "../script/ElysiumAllowlist.sol";

struct ModifyLiquidityParams {
    int24 tickLower;
    int24 tickUpper;
    int256 liquidityDelta;
    bytes32 salt;
}

interface IPMFull {
    function initialize(PoolKey memory key, uint160 sqrtPriceX96) external returns (int24);
    function modifyLiquidity(PoolKey memory key, ModifyLiquidityParams memory params, bytes calldata hookData)
        external
        returns (int256, int256);
    function unlock(bytes calldata data) external returns (bytes memory);
    function sync(address currency) external;
    function settle() external payable returns (uint256);
    function take(address currency, address to, uint256 amount) external;
}

interface IERC20T {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}

interface IQuoter {
    function quoteExactIn(PoolKey memory key, bool zeroForOne, uint128 amountIn) external returns (uint256);
}

/// @dev ERC-20 that burns 5% of every transfer unless the sender or receiver is `exempt` (the LP helper).
contract TaxToken {
    string public constant name = "Tax";
    string public constant symbol = "TAX";
    uint8 public constant decimals = 18;
    uint256 public totalSupply;
    address public immutable exempt;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(address exempt_, uint256 supply) {
        exempt = exempt_;
        balanceOf[exempt_] = supply;
        totalSupply = supply;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        _move(msg.sender, to, a);
        return true;
    }

    function transferFrom(address from, address to, uint256 a) external returns (bool) {
        allowance[from][msg.sender] -= a;
        _move(from, to, a);
        return true;
    }

    function _move(address from, address to, uint256 a) internal {
        balanceOf[from] -= a;
        uint256 tax = (from == exempt || to == exempt) ? 0 : a * 5 / 100;
        balanceOf[to] += a - tax;
        totalSupply -= tax;
    }
}

/// @dev Plain ERC-20 for the partial-fill tests (no tax).
contract PlainToken {
    string public constant name = "Plain";
    string public constant symbol = "PLN";
    uint8 public constant decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
        totalSupply += a;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function transferFrom(address from, address to, uint256 a) external returns (bool) {
        allowance[from][msg.sender] -= a;
        balanceOf[from] -= a;
        balanceOf[to] += a;
        return true;
    }
}

/// @dev Minimal v4 liquidity helper (adds or removes liquidity, pays or takes both currencies).
contract LpHelper {
    IPMFull public immutable pm;

    constructor(IPMFull pm_) {
        pm = pm_;
    }

    receive() external payable {}

    function modify(PoolKey memory key, int24 lo, int24 hi, int256 liq) external {
        pm.unlock(abi.encode(key, lo, hi, liq));
    }

    function unlockCallback(bytes calldata d) external returns (bytes memory) {
        require(msg.sender == address(pm), "pm");
        (PoolKey memory key, int24 lo, int24 hi, int256 liq) = abi.decode(d, (PoolKey, int24, int24, int256));
        (int256 delta,) = pm.modifyLiquidity(key, ModifyLiquidityParams(lo, hi, liq, bytes32(0)), "");
        _square(key.currency0, int128(delta >> 128));
        _square(key.currency1, int128(delta));
        return "";
    }

    function _square(address c, int128 a) internal {
        if (a < 0) {
            uint256 amt = uint256(uint128(-a));
            if (c == address(0)) {
                pm.settle{value: amt}();
            } else {
                pm.sync(c);
                IERC20T(c).transfer(address(pm), amt);
                pm.settle();
            }
        } else if (a > 0) {
            pm.take(c, address(this), uint256(uint128(a)));
        }
    }
}

/// @notice Fork tests that build their own v4 pools on the live PoolManager, plus quoter parity on live pools.
contract ElyTradeExecutorPoolsTest is Test {
    address constant POOL_MANAGER = 0xE2e105d3F7209A9DA11f83cCf3E7398a753823F1;
    address constant WHYPE = 0xbA876237B0F021A6c6D852d6c26E107997cC5E81;
    address constant OBOL = 0x4De07902f28D00736E29AA5739deA2D4ce98aACC;
    address constant QUOTER = 0xc6E9a8E1a99023B67067B8A3605403b8d7B3A157;
    address constant HOOK_MONTRA = 0x6b1216A40B65c83e9c9e18a562C446697B8cf8EC;
    address constant HOOK_ASCEND = 0xe0dEF4221b9840a610D4e7d55812a79A6431a8eC;
    address constant DELTA = 0x8ECeA9f132215deec70111eEd4eB709dE97C2b05;
    address constant HYPERHUB = 0xdf29234b872312AA2669B60608291dE871Ed4E22;
    uint160 constant SQRT_1_1 = 79228162514264337593543950336; // price 1.0

    ElyTradeExecutor ex;
    address payable collector;
    LpHelper lp;

    function setUp() public {
        string memory url = vm.envString("ELY_FORK_URL");
        uint256 blk = vm.envOr("ELY_FORK_BLOCK", uint256(0));
        if (blk == 0) vm.createSelectFork(url);
        else vm.createSelectFork(url, blk);
        require(block.chainid == 99901, "fork is not Elysium 99901");
        collector = payable(makeAddr("feeCollector"));
        ex = new ElyTradeExecutor(
            POOL_MANAGER, WHYPE, OBOL, collector, 10 ether, ElysiumAllowlist.hooks(), ElysiumAllowlist.routePools()
        );
        lp = new LpHelper(IPMFull(POOL_MANAGER));
        vm.deal(address(lp), 1_000 ether);
    }

    /// @dev An executor with the default allowlist plus one extra hookless route pool (test pools only).
    function _exWithRoutePool(PoolKey memory extra) internal returns (ElyTradeExecutor) {
        PoolKey[] memory def = ElysiumAllowlist.routePools();
        PoolKey[] memory pools = new PoolKey[](def.length + 1);
        for (uint256 i; i < def.length; ++i) {
            pools[i] = def[i];
        }
        pools[def.length] = extra;
        return new ElyTradeExecutor(POOL_MANAGER, WHYPE, OBOL, collector, 10 ether, ElysiumAllowlist.hooks(), pools);
    }

    function _one(PoolKey memory a) internal pure returns (PoolKey[] memory p) {
        p = new PoolKey[](1);
        p[0] = a;
    }

    /// @dev 5% transfer tax on both legs: the wallet gets what lands in its balance, the sell swaps what the
    ///      pool manager really received, minOut is checked on those measured amounts, and nothing stays behind.
    function test_taxedToken_buy_and_sell() public {
        TaxToken tax = new TaxToken(address(lp), 1_000_000 ether);
        PoolKey memory key = PoolKey(address(0), address(tax), 3000, 60, address(0));
        IPMFull(POOL_MANAGER).initialize(key, SQRT_1_1);
        lp.modify(key, -887220, 887220, 500 ether);
        // the test pool is hookless, so this test uses an executor that has it as a route pool
        ex = _exWithRoutePool(key);

        address w = makeAddr("taxWallet");
        vm.deal(w, 10 ether);
        uint256 snap = vm.snapshotState();
        vm.prank(w);
        uint256 got = ex.buy{value: 1 ether}(_one(key), address(tax), 0, 100, 0.002 ether, block.timestamp);
        assertEq(tax.balanceOf(w), got, "measured = wallet balance");
        assertGt(got, 0);
        assertEq(tax.balanceOf(address(ex)), 0);
        assertEq(address(ex).balance, 0);

        // minOut is checked on the taxed (received) amount: got + 1 must fail
        vm.revertToState(snap);
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.Slippage.selector, got, got + 1));
        ex.buy{value: 1 ether}(_one(key), address(tax), got + 1, 100, 0.002 ether, block.timestamp);
        vm.prank(w);
        ex.buy{value: 1 ether}(_one(key), address(tax), got, 100, 0.002 ether, block.timestamp);

        // sell the whole balance; the 5% tax on the way into the pool manager is handled by settling first
        vm.startPrank(w);
        tax.approve(address(ex), got);
        uint256 hBefore = w.balance;
        uint256 cBefore = collector.balance;
        uint256 net = ex.sell(_one(key), address(tax), got, 1, 100, 0.002 ether, block.timestamp);
        vm.stopPrank();
        assertEq(tax.balanceOf(w), 0);
        assertEq(w.balance - hBefore, net);
        assertGt(collector.balance - cBefore, 0.002 ether);
        assertEq(tax.balanceOf(address(ex)), 0);
        assertEq(address(ex).balance, 0);
    }

    /// @dev Output parity with the bot's quoter (same pool, same swap input) on a Montra and an Ascend pool.
    function test_quoter_parity_montra_and_ascend() public {
        uint256 gross = 0.5 ether;
        uint256 swapIn = gross - gross * 100 / 10_000 - 0.002 ether;
        address w = makeAddr("parity");
        vm.deal(w, 10 ether);

        PoolKey memory m = PoolKey(address(0), DELTA, 8388608, 200, HOOK_MONTRA);
        uint256 snap = vm.snapshotState();
        uint256 q = IQuoter(QUOTER).quoteExactIn(m, true, uint128(swapIn));
        vm.revertToState(snap);
        vm.prank(w);
        uint256 got = ex.buy{value: gross}(_one(m), DELTA, 0, 100, 0.002 ether, block.timestamp);
        assertEq(got, q, "montra: executor out == quoter out");

        (address c0, address c1) =
            uint160(HYPERHUB) < uint160(WHYPE) ? (HYPERHUB, WHYPE) : (WHYPE, HYPERHUB);
        PoolKey memory a = PoolKey(c0, c1, 8388608, 200, HOOK_ASCEND);
        snap = vm.snapshotState();
        q = IQuoter(QUOTER).quoteExactIn(a, c0 == WHYPE, uint128(swapIn));
        vm.revertToState(snap);
        vm.prank(w);
        got = ex.buy{value: gross}(_one(a), HYPERHUB, 0, 100, 0.002 ether, block.timestamp);
        assertEq(got, q, "ascend: executor out == quoter out");
    }

    /// @dev Former residual risk 1 (README): a stolen trade key sells the wallet's bag into a pool the attacker made
    ///      (hookless, at a price where the token is worth ~nothing) with minOut = 0. The pool allowlist now
    ///      refuses that pool, so the bag stays in the wallet. The second half shows the attack is real: an executor
    ///      that had this trap pool on its list loses the whole bag, as the old contract did.
    function test_stolenKey_sellIntoAttackerPool_blocked() public {
        address w = makeAddr("victim");
        vm.deal(w, 1 ether);
        PoolKey memory real = PoolKey(address(0), DELTA, 8388608, 200, HOOK_MONTRA);
        vm.prank(w);
        uint256 bag = ex.buy{value: 0.5 ether}(_one(real), DELTA, 0, 100, 0.002 ether, block.timestamp);

        // attacker: hookless DELTA/HYPE pool at a price where DELTA is worth ~nothing, liquidity up to the max tick
        PoolKey memory trap = PoolKey(address(0), DELTA, 0, 60, address(0));
        // sqrt price 5e8 (tick ~400622): ~2.5e17 DELTA wei per HYPE wei, about 500 billion times below the real price
        uint256 lpHypeBefore = address(lp).balance;
        IPMFull(POOL_MANAGER).initialize(trap, 39614081257132168796771975168000000000);
        lp.modify(trap, 400680, 887220, 1e18);
        bytes32 trapId = keccak256(abi.encode(trap));
        assertFalse(ex.isAllowedPool(trap), "trap pool is not allowed");

        // stolen trade key signs an allowed call: exact approve + sell(trap pool, minOut 0, no fees) -> refused
        vm.startPrank(w);
        IERC20T(DELTA).approve(address(ex), bag);
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.PoolNotAllowed.selector, trapId, address(0)));
        ex.sell(_one(trap), DELTA, bag, 0, 0, 0, block.timestamp);
        vm.stopPrank();
        assertEq(IERC20T(DELTA).balanceOf(w), bag, "wallet keeps the whole bag");

        // counter-check: with the trap pool on the list (what the contract allowed before), the bag is gone
        ElyTradeExecutor open = _exWithRoutePool(trap);
        vm.startPrank(w);
        IERC20T(DELTA).approve(address(open), bag);
        uint256 net = open.sell(_one(trap), DELTA, bag, 0, 0, 0, block.timestamp);
        vm.stopPrank();
        assertLt(net, 1e9, "wallet got dust HYPE");
        assertEq(IERC20T(DELTA).balanceOf(w), 0, "wallet lost the whole bag");
        lp.modify(trap, 400680, 887220, -1e18);
        assertGt(IERC20T(DELTA).balanceOf(address(lp)), bag * 99 / 100, "attacker holds the tokens");
        assertLe(lpHypeBefore - address(lp).balance, 1e9, "attacker spent < 1 gwei of HYPE");
    }

    bytes32 constant SELL_TOPIC = keccak256(
        "Sell(address,address,uint8,uint256,uint256,uint256,uint256,uint256,uint256,uint256)"
    );
    bytes32 constant BUY_TOPIC =
        keccak256("Buy(address,address,uint8,uint256,uint256,uint256,uint256,uint256,uint256)");

    struct SellEv {
        uint8 route;
        uint256 amountIn;
        uint256 tokensDebited;
        uint256 tokensSold;
        uint256 grossOut;
        uint256 netOut;
        uint256 pctFee;
        uint256 flatFee;
    }

    function _sellEv() internal returns (SellEv memory e) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 n;
        for (uint256 i; i < logs.length; i++) {
            if (logs[i].emitter == address(ex) && logs[i].topics[0] == SELL_TOPIC) {
                (e.route, e.amountIn, e.tokensDebited, e.tokensSold, e.grossOut, e.netOut, e.pctFee, e.flatFee) = abi.decode(
                    logs[i].data, (uint8, uint256, uint256, uint256, uint256, uint256, uint256, uint256)
                );
                n++;
            }
        }
        require(n == 1, "exactly one Sell event");
    }

    /// @dev A hookless test pool with liquidity only in ticks [-600, 600] around price 1.0 (~0.3 of each side),
    ///      so a large trade fills only partly (the swap runs to the price limit with no liquidity left).
    function _narrowPool(address tok) internal returns (PoolKey memory key) {
        key = PoolKey(address(0), tok, 3000, 60, address(0));
        IPMFull(POOL_MANAGER).initialize(key, SQRT_1_1);
        lp.modify(key, -600, 600, 10 ether);
        ex = _exWithRoutePool(key);
    }

    /// @dev C1 (third review, medium #5): a partial sell. The event reports the request AND the wallet's measured
    ///      net debit and what the pool consumed; the unswapped part is back in the wallet.
    function test_partialSell_event_reports_measured_debit() public {
        PlainToken tok = new PlainToken();
        tok.mint(address(lp), 1_000 ether);
        PoolKey memory key = _narrowPool(address(tok));
        address w = makeAddr("partialSeller");
        tok.mint(w, 5 ether);

        vm.startPrank(w);
        tok.approve(address(ex), 5 ether);
        uint256 hBefore = w.balance;
        vm.recordLogs();
        uint256 net = ex.sell(_one(key), address(tok), 5 ether, 1, 100, 0.002 ether, block.timestamp);
        vm.stopPrank();
        SellEv memory e = _sellEv();

        uint256 left = tok.balanceOf(w);
        assertGt(left, 4 ether, "most of the request came back (partial fill)");
        assertEq(e.amountIn, 5 ether, "amountIn = the request");
        assertEq(e.tokensDebited, 5 ether - left, "tokensDebited = measured wallet decrease");
        assertEq(e.tokensSold, e.tokensDebited, "no tax: sold == debited");
        assertLt(e.tokensSold, 0.4 ether, "the pool took only its in-range liquidity");
        assertEq(e.netOut, net);
        assertEq(w.balance - hBefore, net);
        assertEq(e.netOut, e.grossOut - e.grossOut * 100 / 10_000 - 0.002 ether);
        assertEq(tok.balanceOf(address(ex)), 0, "executor keeps no token");
        assertEq(address(ex).balance, 0, "executor keeps no HYPE");
        assertEq(tok.allowance(w, address(ex)), 0, "the whole approval was used (pulled, then part refunded)");
    }

    /// @dev C1 with a 5% transfer tax on a partial sell: the wallet loses the request minus the taxed refund;
    ///      tokensSold is in pool-manager units (after the tax on the way in).
    function test_partialSell_taxed_debit_is_measured() public {
        TaxToken tax = new TaxToken(address(lp), 1_000_000 ether);
        PoolKey memory key = _narrowPool(address(tax));
        address w = makeAddr("taxPartial");
        vm.prank(address(lp));
        tax.transfer(w, 5 ether); // from the exempt LP: no tax

        vm.startPrank(w);
        tax.approve(address(ex), 5 ether);
        vm.recordLogs();
        ex.sell(_one(key), address(tax), 5 ether, 1, 100, 0.002 ether, block.timestamp);
        vm.stopPrank();
        SellEv memory e = _sellEv();
        uint256 left = tax.balanceOf(w);
        uint256 paid = 5 ether - 5 ether * 5 / 100;
        uint256 back = paid - e.tokensSold; // unswapped part the pool manager returns
        assertEq(e.tokensDebited, 5 ether - left, "debit measured on the wallet");
        assertEq(left, back - back * 5 / 100, "refund of the unswapped part, taxed again");
        assertLt(e.tokensSold, paid);
        assertGt(e.tokensDebited, e.tokensSold, "the wallet lost more than the pool used (two taxes)");
    }

    /// @dev Partial buy: the unfilled HYPE comes back, the daily limit counts gross - refund, the event says so.
    function test_partialBuy_refund_and_daily_spend() public {
        PlainToken tok = new PlainToken();
        tok.mint(address(lp), 1_000 ether);
        PoolKey memory key = _narrowPool(address(tok));
        address w = makeAddr("partialBuyer");
        vm.deal(w, 10 ether);
        vm.recordLogs();
        vm.prank(w);
        uint256 got = ex.buy{value: 5 ether}(_one(key), address(tok), 1, 100, 0.002 ether, block.timestamp);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 refund;
        uint256 tokensOut;
        for (uint256 i; i < logs.length; i++) {
            if (logs[i].emitter == address(ex) && logs[i].topics[0] == BUY_TOPIC) {
                (,,, refund, tokensOut,,) =
                    abi.decode(logs[i].data, (uint8, uint256, uint256, uint256, uint256, uint256, uint256));
            }
        }
        assertGt(refund, 4 ether, "most HYPE came back");
        assertEq(tokensOut, got);
        assertEq(tok.balanceOf(w), got);
        assertEq(w.balance, 10 ether - 5 ether + refund, "wallet paid gross - refund");
        assertEq(ex.spentToday(w), 5 ether - refund, "daily limit counts what left the wallet");
        assertEq(address(ex).balance, 0);
    }
}
