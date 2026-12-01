// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {ElyTradeExecutor, PoolKey} from "../src/ElyTradeExecutor.sol";

/// Non-fork unit tests for the total fee cap (audit 1 Dec 2026, finding "fee can take almost a whole tiny trade").
/// Run: forge test --match-path test/ElyTradeExecutor.unit.t.sol (no ELY_FORK_URL needed).

contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function transfer(address to, uint256 v) external returns (bool) {
        balanceOf[msg.sender] -= v;
        balanceOf[to] += v;
        return true;
    }

    function approve(address s, uint256 v) external returns (bool) {
        allowance[msg.sender][s] = v;
        return true;
    }

    function transferFrom(address f, address to, uint256 v) external returns (bool) {
        allowance[f][msg.sender] -= v;
        balanceOf[f] -= v;
        balanceOf[to] += v;
        return true;
    }
}

/// @dev Stand-in for the Obol launchpad: buy mints 1000 tokens per wei, sell pays `sellOut` HYPE.
contract MockObol {
    uint256 public sellOut;

    function setSellOut(uint256 v) external {
        sellOut = v;
    }

    function buy(address token, uint256, uint256, uint256) external payable {
        MockToken(token).mint(msg.sender, msg.value * 1000);
    }

    function sell(address token, uint256 tokensIn, uint256, uint256) external {
        MockToken(token).transferFrom(msg.sender, address(this), tokensIn);
        (bool ok,) = msg.sender.call{value: sellOut}("");
        require(ok, "pay");
    }

    receive() external payable {}
}

contract UnitFeeHarness is ElyTradeExecutor {
    constructor(address[] memory hooks_)
        ElyTradeExecutor(address(0x1111), address(0x2222), address(0x3333), payable(address(4)), 10 ether, hooks_, new PoolKey[](0))
    {}

    function buyFees(uint256 gross, uint256 bps, uint256 flat) external pure returns (uint256, uint256) {
        return _buyFees(gross, bps, flat);
    }

    function sellFees(uint256 out, uint256 bps, uint256 flat) external pure returns (uint256, uint256, uint256) {
        _checkFeeArgs(bps, flat);
        return _sellFees(out, bps, flat);
    }
}

contract ElyTradeExecutorUnitTest is Test {
    ElyTradeExecutor ex;
    MockObol obol;
    MockToken tok;
    address payable collector = payable(makeAddr("collector"));
    address w = makeAddr("wallet");

    // the bot's real fees (config.ts BOT_FEE_RULES): 1.00 % standard, 0.75 % holder, 0.002 HYPE flat
    uint256 constant FLAT = 0.002 ether;
    uint256 constant MIN_BUY = 0.05 ether; // copy-wallet.ts COPY_BUY_MIN_WEI

    function setUp() public {
        obol = new MockObol();
        tok = new MockToken();
        address[] memory hooks = new address[](1);
        hooks[0] = address(obol);
        ex = new ElyTradeExecutor(address(0x1111), address(0x2222), address(obol), collector, 10 ether, hooks, new PoolKey[](0));
        vm.deal(w, 100 ether);
        vm.deal(address(obol), 100 ether);
    }

    function test_constants() public view {
        assertEq(ex.MAX_TOTAL_FEE_BPS(), 500);
        assertLe(ex.MAX_FEE_BPS(), ex.MAX_TOTAL_FEE_BPS());
    }

    /// The audit case: 0.0101 HYPE with a 0.01 flat fee would send ~99 % to the collector. Now it reverts.
    function test_audit_case_buy_reverts() public {
        PoolKey[] memory p = new PoolKey[](1);
        p[0] = PoolKey(address(0), address(tok), 0, 60, address(obol));
        vm.startPrank(w);
        uint256 cap = uint256(0.0101 ether) * 500 / 10_000;
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.TotalFeeTooHigh.selector, 0.01 ether, cap));
        ex.buyObol{value: 0.0101 ether}(address(tok), 0, 0, 0.01 ether, block.timestamp);
        // v4 buy: the fee check runs before the pool manager is touched
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.TotalFeeTooHigh.selector, 0.01 ether, cap));
        ex.buy{value: 0.0101 ether}(p, address(tok), 0, 0, 0.01 ether, block.timestamp);
        vm.stopPrank();
        assertEq(collector.balance, 0);
    }

    /// Normal bot buys pass: the minimum buy 0.05 HYPE is 4.75 % (holder) / exactly 5.00 % (standard).
    function test_bot_normal_buys_pass() public {
        uint256[2] memory bpsList = [uint256(75), 100];
        uint256[3] memory sizes = [MIN_BUY, 0.1 ether, 1 ether];
        vm.startPrank(w);
        for (uint256 i; i < 2; ++i) {
            for (uint256 j; j < 3; ++j) {
                uint256 before = collector.balance;
                ex.buyObol{value: sizes[j]}(address(tok), 0, bpsList[i], FLAT, block.timestamp);
                uint256 fee = collector.balance - before;
                assertEq(fee, sizes[j] * bpsList[i] / 10_000 + FLAT);
                assertLe(fee * 10_000, sizes[j] * 500);
            }
        }
        // just under the minimum (0.0499 HYPE) at 1 % + 0.002 is over 5 %
        vm.expectPartialRevert(ElyTradeExecutor.TotalFeeTooHigh.selector);
        ex.buyObol{value: 0.0499 ether}(address(tok), 0, 100, FLAT, block.timestamp);
        vm.stopPrank();
    }

    function _sell(uint256 out, uint256 bps, uint256 flat) internal returns (uint256 net, uint256 pctFee, uint256 flatFee) {
        obol.setSellOut(out);
        tok.mint(w, 1e18);
        vm.startPrank(w);
        tok.approve(address(ex), 1e18);
        vm.recordLogs();
        net = ex.sellObol(address(tok), 1e18, 0, bps, flat, block.timestamp);
        vm.stopPrank();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 topic = keccak256("Sell(address,address,uint8,uint256,uint256,uint256,uint256,uint256,uint256,uint256)");
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(ex) && logs[i].topics[0] == topic) {
                (,,,,, , pctFee, flatFee) =
                    abi.decode(logs[i].data, (uint8, uint256, uint256, uint256, uint256, uint256, uint256, uint256));
            }
        }
    }

    /// A small sell (0.02 HYPE out, e.g. a stop-loss on a 0.05 buy) does not revert: the flat fee is cut to the cap.
    function test_small_sell_flat_cut_to_cap() public {
        uint256 before = collector.balance;
        (uint256 net, uint256 pctFee, uint256 flatFee) = _sell(0.02 ether, 100, FLAT);
        assertEq(pctFee, 0.0002 ether);
        assertEq(flatFee, 0.0008 ether, "flat cut so pct + flat = 5 %");
        assertEq(collector.balance - before, 0.001 ether);
        assertEq(net, 0.019 ether);
    }

    /// Above the cap nothing changes: 1 HYPE out pays 1 % + the full flat fee.
    function test_sell_under_cap_unchanged() public {
        uint256 before = collector.balance;
        (uint256 net, uint256 pctFee, uint256 flatFee) = _sell(1 ether, 75, FLAT);
        assertEq(pctFee, 0.0075 ether);
        assertEq(flatFee, FLAT);
        assertEq(collector.balance - before, 0.0075 ether + FLAT);
        assertEq(net, 1 ether - 0.0075 ether - FLAT);
    }

    /// The audit case on the sell side: 0.0101 HYPE out with a 0.01 flat fee pays 5 % at most.
    function test_audit_case_sell_capped() public {
        (uint256 net, uint256 pctFee, uint256 flatFee) = _sell(0.0101 ether, 0, 0.01 ether);
        assertEq(pctFee, 0);
        assertEq(flatFee, uint256(0.0101 ether) * 500 / 10_000);
        assertEq(net, 0.0101 ether - flatFee);
    }

    function test_zero_out_sell_reverts_trade_too_small() public {
        obol.setSellOut(0);
        tok.mint(w, 1e18);
        vm.startPrank(w);
        tok.approve(address(ex), 1e18);
        vm.expectRevert(ElyTradeExecutor.TradeTooSmall.selector);
        ex.sellObol(address(tok), 1e18, 0, 100, FLAT, block.timestamp);
        vm.stopPrank();
    }

    function testFuzz_total_fee_never_above_cap(uint256 gross, uint256 bps, uint256 flat) public {
        address[] memory hooks = new address[](1);
        hooks[0] = address(obol);
        UnitFeeHarness h = new UnitFeeHarness(hooks);
        gross = bound(gross, 1, 1_000_000 ether);
        bps = bound(bps, 0, 100);
        flat = bound(flat, 0, 0.01 ether);
        uint256 cap = gross * 500 / 10_000;
        uint256 pct0 = gross * bps / 10_000;
        {
            (uint256 pct, uint256 f, uint256 net) = h.sellFees(gross, bps, flat);
            assertEq(pct, pct0);
            assertLe(pct + f, cap);
            assertEq(f, pct0 + flat <= cap ? flat : cap - pct0);
            assertEq(net + pct + f, gross);
            assertGt(net, 0);
        }
        if (pct0 + flat > cap) {
            vm.expectPartialRevert(ElyTradeExecutor.TotalFeeTooHigh.selector);
            h.buyFees(gross, bps, flat);
        } else {
            (uint256 pct, uint256 swapIn) = h.buyFees(gross, bps, flat);
            assertEq(pct, pct0);
            assertEq(swapIn, gross - pct0 - flat);
        }
    }
}
